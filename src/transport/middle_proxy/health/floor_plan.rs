use super::*;

const ME_CLIENTS_PER_WRITER_TARGET: usize = 400;

pub(super) fn adaptive_floor_class_min(
    pool: &Arc<MePool>,
    endpoint_count: usize,
    base_required: usize,
) -> usize {
    if endpoint_count <= 1 {
        let min_single = (pool
            .floor_runtime
            .me_adaptive_floor_min_writers_single_endpoint
            .load(std::sync::atomic::Ordering::Relaxed) as usize)
            .max(1);
        min_single.min(base_required.max(1))
    } else {
        pool.adaptive_floor_min_writers_multi_endpoint()
            .min(base_required.max(1))
    }
}

pub(super) fn adaptive_floor_class_max(
    pool: &Arc<MePool>,
    endpoint_count: usize,
    base_required: usize,
    cpu_cores: usize,
) -> usize {
    let extra_per_core = if endpoint_count <= 1 {
        pool.adaptive_floor_max_extra_single_per_core()
    } else {
        pool.adaptive_floor_max_extra_multi_per_core()
    };
    base_required.saturating_add(cpu_cores.saturating_mul(extra_per_core))
}

pub(super) fn list_writer_ids_for_endpoints(
    dc: i32,
    endpoints: &[SocketAddr],
    live_writer_ids_by_addr: &HashMap<(i32, SocketAddr), Vec<u64>>,
) -> Vec<u64> {
    let mut out = Vec::<u64>::new();
    for endpoint in endpoints {
        if let Some(ids) = live_writer_ids_by_addr.get(&(dc, *endpoint)) {
            out.extend(ids.iter().copied());
        }
    }
    out
}

pub(super) async fn build_family_floor_plan(
    pool: &Arc<MePool>,
    family: IpFamily,
    dc_endpoints: &HashMap<i32, Vec<SocketAddr>>,
    live_addr_counts: &HashMap<(i32, SocketAddr), usize>,
    live_writer_ids_by_addr: &HashMap<(i32, SocketAddr), Vec<u64>>,
    bound_clients_by_writer: &HashMap<u64, usize>,
) -> FamilyFloorPlan {
    let mut entries = Vec::<DcFloorPlanEntry>::new();
    let mut by_dc = HashMap::<i32, DcFloorPlanEntry>::new();
    let mut family_active_total = 0usize;

    let floor_mode = pool.floor_mode();
    let is_adaptive = floor_mode == MeFloorMode::Adaptive;
    let cpu_cores = pool.adaptive_floor_effective_cpu_cores().max(1);
    let (active_writers_current, warm_writers_current, _) =
        pool.non_draining_writer_counts_by_contour().await;

    for (dc, endpoints) in dc_endpoints {
        if endpoints.is_empty() {
            continue;
        }
        let _key = (*dc, family);
        let base_required = pool.required_writers_for_dc(endpoints.len()).max(1);
        let min_required = if is_adaptive {
            adaptive_floor_class_min(pool, endpoints.len(), base_required)
        } else {
            base_required
        };
        let mut max_required = if is_adaptive {
            adaptive_floor_class_max(pool, endpoints.len(), base_required, cpu_cores)
        } else {
            base_required
        };
        if max_required < min_required {
            max_required = min_required;
        }
        let writer_ids = list_writer_ids_for_endpoints(*dc, endpoints, live_writer_ids_by_addr);
        let has_bound_clients = has_bound_clients_on_endpoint(&writer_ids, bound_clients_by_writer);
        let dc_bound_clients = writer_ids
            .iter()
            .map(|writer_id| bound_clients_by_writer.get(writer_id).copied().unwrap_or(0))
            .fold(0usize, usize::saturating_add);
        let demand_required = dc_bound_clients.div_ceil(ME_CLIENTS_PER_WRITER_TARGET);
        // We initialize target_required at base_required (or higher when bound-client
        // demand exceeds base_required) to prevent 0-writer blackouts caused by
        // proactively dropping an idle DC to a single fragile connection.
        // The Adaptive Floor constraint loop below will gracefully compress idle DCs
        // (prioritized via has_bound_clients = false) to min_required only when global capacity is reached.
        let desired_raw = base_required.max(demand_required);
        let target_required = desired_raw.clamp(min_required, max_required);
        let alive = endpoints
            .iter()
            .map(|endpoint| {
                live_addr_counts
                    .get(&(*dc, *endpoint))
                    .copied()
                    .unwrap_or(0)
            })
            .sum::<usize>();
        family_active_total = family_active_total.saturating_add(alive);

        entries.push(DcFloorPlanEntry {
            dc: *dc,
            endpoints: endpoints.clone(),
            alive,
            min_required,
            target_required,
            max_required,
            has_bound_clients,
            floor_capped: false,
        });
    }

    if entries.is_empty() {
        let active_cap_configured_total = pool.adaptive_floor_active_cap_configured_total();
        let warm_cap_configured_total = pool.adaptive_floor_warm_cap_configured_total();
        return FamilyFloorPlan {
            by_dc,
            active_cap_configured_total,
            active_cap_effective_total: active_cap_configured_total,
            warm_cap_configured_total,
            warm_cap_effective_total: warm_cap_configured_total,
            active_writers_current,
            warm_writers_current,
        };
    }

    if !is_adaptive {
        let target_total = entries
            .iter()
            .map(|entry| entry.target_required)
            .sum::<usize>();
        let active_cap_configured_total = pool.adaptive_floor_active_cap_configured_total();
        let warm_cap_configured_total = pool.adaptive_floor_warm_cap_configured_total();
        for entry in entries {
            by_dc.insert(entry.dc, entry);
        }
        return FamilyFloorPlan {
            by_dc,
            active_cap_configured_total,
            active_cap_effective_total: active_cap_configured_total.max(target_total),
            warm_cap_configured_total,
            warm_cap_effective_total: warm_cap_configured_total,
            active_writers_current,
            warm_writers_current,
        };
    }

    let active_cap_configured_total = pool.adaptive_floor_active_cap_configured_total();
    let warm_cap_configured_total = pool.adaptive_floor_warm_cap_configured_total();
    let other_active = active_writers_current.saturating_sub(family_active_total);
    let min_sum = entries
        .iter()
        .map(|entry| entry.min_required)
        .sum::<usize>();
    let mut target_sum = entries
        .iter()
        .map(|entry| entry.target_required)
        .sum::<usize>();
    let family_cap = active_cap_configured_total
        .saturating_sub(other_active)
        .max(min_sum);
    if target_sum > family_cap {
        entries.sort_by_key(|entry| {
            (
                entry.has_bound_clients,
                std::cmp::Reverse(entry.target_required.saturating_sub(entry.min_required)),
                std::cmp::Reverse(entry.alive),
                entry.dc.abs(),
                entry.dc,
                entry.endpoints.len(),
                entry.max_required,
            )
        });
        let mut changed = true;
        while target_sum > family_cap && changed {
            changed = false;
            for entry in &mut entries {
                if target_sum <= family_cap {
                    break;
                }
                if entry.target_required > entry.min_required {
                    entry.target_required -= 1;
                    entry.floor_capped = true;
                    target_sum -= 1;
                    changed = true;
                }
            }
        }
    }

    for entry in entries {
        by_dc.insert(entry.dc, entry);
    }
    let active_cap_effective_total =
        active_cap_configured_total.max(other_active.saturating_add(min_sum));
    FamilyFloorPlan {
        by_dc,
        active_cap_configured_total,
        active_cap_effective_total,
        warm_cap_configured_total,
        warm_cap_effective_total: warm_cap_configured_total,
        active_writers_current,
        warm_writers_current,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::transport::middle_proxy::pool_writer_security_tests::make_pool;

    #[tokio::test]
    async fn adaptive_floor_scales_target_with_bound_clients_and_clamps_to_max() {
        let pool = make_pool().await;
        pool.single_endpoint_runtime
            .me_single_endpoint_shadow_writers
            .store(2, Ordering::Relaxed);
        pool.floor_runtime
            .me_floor_mode
            .store(MeFloorMode::Adaptive.as_u8(), Ordering::Relaxed);
        pool.floor_runtime
            .me_adaptive_floor_min_writers_single_endpoint
            .store(1, Ordering::Relaxed);
        pool.floor_runtime
            .me_adaptive_floor_cpu_cores_override
            .store(2, Ordering::Relaxed);
        pool.floor_runtime
            .me_adaptive_floor_max_extra_writers_single_per_core
            .store(2, Ordering::Relaxed);
        pool.floor_runtime
            .me_adaptive_floor_max_active_writers_per_core
            .store(32, Ordering::Relaxed);
        pool.floor_runtime
            .me_adaptive_floor_max_active_writers_global
            .store(64, Ordering::Relaxed);

        let base_required = pool.required_writers_for_dc(1).max(1);
        let expected_max = base_required + 4;
        let endpoint = SocketAddr::from(([203, 0, 113, 10], 443));
        let dc_endpoints = HashMap::from([(2, vec![endpoint])]);
        let live_addr_counts = HashMap::from([((2, endpoint), 2)]);
        let live_writer_ids_by_addr = HashMap::from([((2, endpoint), vec![10, 11])]);

        // Idle DC keeps base_required.
        let idle_plan = build_family_floor_plan(
            &pool,
            IpFamily::V4,
            &dc_endpoints,
            &live_addr_counts,
            &live_writer_ids_by_addr,
            &HashMap::new(),
        )
        .await;
        let idle_entry = &idle_plan.by_dc[&2];
        assert_eq!(idle_entry.target_required, base_required);
        assert_eq!(idle_entry.max_required, expected_max);
        assert!(!idle_entry.has_bound_clients);

        // Low bound client count stays at base_required.
        let low_bound = HashMap::from([(10, 100), (11, 200)]);
        let low_plan = build_family_floor_plan(
            &pool,
            IpFamily::V4,
            &dc_endpoints,
            &live_addr_counts,
            &live_writer_ids_by_addr,
            &low_bound,
        )
        .await;
        let low_entry = &low_plan.by_dc[&2];
        assert_eq!(low_entry.target_required, base_required);
        assert!(low_entry.has_bound_clients);

        // High bound client count scales target_required up toward max_required.
        let scaling_bound = HashMap::from([
            (10, (base_required + 1) * ME_CLIENTS_PER_WRITER_TARGET),
            (11, 1),
        ]);
        let scaling_plan = build_family_floor_plan(
            &pool,
            IpFamily::V4,
            &dc_endpoints,
            &live_addr_counts,
            &live_writer_ids_by_addr,
            &scaling_bound,
        )
        .await;
        assert_eq!(scaling_plan.by_dc[&2].target_required, base_required + 2);

        // Excess bound clients clamp at max_required.
        let saturated_bound = HashMap::from([
            (10, (expected_max + 5) * ME_CLIENTS_PER_WRITER_TARGET),
            (11, 500),
        ]);
        let saturated_plan = build_family_floor_plan(
            &pool,
            IpFamily::V4,
            &dc_endpoints,
            &live_addr_counts,
            &live_writer_ids_by_addr,
            &saturated_bound,
        )
        .await;
        assert_eq!(saturated_plan.by_dc[&2].target_required, expected_max);

        // Static floor mode keeps base_required regardless of bound clients.
        pool.floor_runtime
            .me_floor_mode
            .store(MeFloorMode::Static.as_u8(), Ordering::Relaxed);
        let static_plan = build_family_floor_plan(
            &pool,
            IpFamily::V4,
            &dc_endpoints,
            &live_addr_counts,
            &live_writer_ids_by_addr,
            &saturated_bound,
        )
        .await;
        assert_eq!(static_plan.by_dc[&2].target_required, base_required);
        assert_eq!(static_plan.by_dc[&2].max_required, base_required);
    }
}
