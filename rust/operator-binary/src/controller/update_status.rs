//! The update_status step in the SupersetCluster controller.

use snafu::{ResultExt, Snafu};
use stackable_operator::{
    client::Client,
    k8s_openapi::api::apps::v1::{Deployment, StatefulSet},
    kube::core::DeserializeGuard,
    status::condition::{
        compute_conditions, deployment::DeploymentConditionBuilder,
        operations::ClusterOperationsConditionBuilder, statefulset::StatefulSetConditionBuilder,
    },
    v2::cluster_status,
};
use strum::{EnumDiscriminants, IntoStaticStr};

use crate::{
    SUPERSET_OPERATOR_NAME, built_info,
    controller::{Applied, CONTROLLER_NAME, KubernetesResources, OPERATOR_NAME, PRODUCT_NAME},
    crd::v1alpha1::{SupersetCluster, SupersetClusterStatus},
};

#[derive(Snafu, Debug, EnumDiscriminants)]
#[strum_discriminants(derive(IntoStaticStr))]
pub enum Error {
    #[snafu(display("failed to update status"))]
    ApplyStatus {
        source: stackable_operator::client::Error,
    },
}

type Result<T, E = Error> = std::result::Result<T, E>;

/// Patches the conditions in the status of the [`SupersetCluster`] after a reconciliation failed.
///
/// All other status fields are not part of the patch and keep their values. There are no applied
/// resources, so the deployed StatefulSets and Deployments are listed instead.
///
/// `observedGeneration` is not changed, so that a value lower than `metadata.generation` shows
/// that the current spec is not applied.
///
/// The error is not part of the status. The controller publishes it as a Kubernetes Event.
///
/// `superset` may be invalid, i.e. it could not be deserialized. The status is updated in this case
/// as well.
pub async fn update_status_after_error(
    client: &Client,
    superset: &DeserializeGuard<SupersetCluster>,
) {
    let stateful_sets = cluster_status::list_deployed_workloads::<StatefulSet>(
        client,
        &PRODUCT_NAME,
        &OPERATOR_NAME,
        &CONTROLLER_NAME,
        superset,
    )
    .await;
    let stateful_set_cond_builder = StatefulSetConditionBuilder::from_stateful_sets(stateful_sets);

    // Without the Celery roles there are no Deployments, so nothing is known about them if they
    // could not be listed.
    let deployments = cluster_status::list_deployed_workloads::<Deployment>(
        client,
        &PRODUCT_NAME,
        &OPERATOR_NAME,
        &CONTROLLER_NAME,
        superset,
    )
    .await
    .unwrap_or_default();
    let deployment_cond_builder = build_deployment_condition_builder(deployments);

    cluster_status::update_status_after_error(
        client,
        &superset.0,
        |superset| &superset.spec.cluster_config.cluster_operation,
        &[&stateful_set_cond_builder, &deployment_cond_builder],
    )
    .await;
}

/// Computes the cluster status from the applied resources and patches it onto the
/// [`SupersetCluster`].
///
/// Takes [`KubernetesResources<Applied>`], so the type system proves that the conditions are
/// derived from the resources the API server returned rather than from the ones that were merely
/// built. The `Node` role contributes StatefulSet conditions and the `Worker`/`Beat` Celery roles
/// contribute Deployment conditions.
///
/// The status is only patched if it changed, so that the operator does not trigger its own watch.
pub async fn update_status(
    client: &Client,
    superset: &SupersetCluster,
    applied: &KubernetesResources<Applied>,
) -> Result<()> {
    let status = build_status(
        superset,
        applied.stateful_sets.clone(),
        applied.deployments.clone(),
    );

    if superset.status.as_ref() != Some(&status) {
        client
            .apply_patch_status(SUPERSET_OPERATOR_NAME, superset, &status)
            .await
            .context(ApplyStatusSnafu)?;
    }

    Ok(())
}

fn build_status(
    superset: &SupersetCluster,
    stateful_sets: Vec<StatefulSet>,
    deployments: Vec<Deployment>,
) -> SupersetClusterStatus {
    // The Node role runs in StatefulSets.
    let stateful_set_cond_builder =
        StatefulSetConditionBuilder::from_stateful_sets(Some(stateful_sets));
    let deployment_cond_builder = build_deployment_condition_builder(deployments);

    let cluster_operation_cond_builder =
        ClusterOperationsConditionBuilder::new(&superset.spec.cluster_config.cluster_operation);

    // A paused reconciliation succeeds without applying the spec, so the operator version which
    // applied it keeps its value.
    let reconciled_by_operator_version = if superset
        .spec
        .cluster_config
        .cluster_operation
        .reconciliation_paused
    {
        superset
            .status
            .as_ref()
            .and_then(|status| status.reconciled_by_operator_version.clone())
    } else {
        Some(built_info::PKG_VERSION.to_owned())
    };

    SupersetClusterStatus {
        conditions: compute_conditions(
            superset,
            &[
                &stateful_set_cond_builder,
                &deployment_cond_builder,
                &cluster_operation_cond_builder,
            ],
        ),
        observed_generation: superset.metadata.generation,
        reconciled_by_operator_version,
    }
}

fn build_deployment_condition_builder(deployments: Vec<Deployment>) -> DeploymentConditionBuilder {
    let mut deployment_cond_builder = DeploymentConditionBuilder::default();
    for deployment in deployments {
        deployment_cond_builder.add(deployment);
    }

    deployment_cond_builder
}

#[cfg(test)]
mod tests {
    use stackable_operator::{
        k8s_openapi::api::apps::v1::{StatefulSetSpec, StatefulSetStatus},
        status::condition::{ClusterCondition, ClusterConditionStatus, ClusterConditionType},
        utils::yaml_from_str_singleton_map,
    };

    use super::*;

    /// A cluster at the given generation, as it is before its first reconciliation.
    fn superset(generation: i64) -> SupersetCluster {
        let mut superset: SupersetCluster = yaml_from_str_singleton_map(
            r#"
            apiVersion: superset.stackable.tech/v1alpha1
            kind: SupersetCluster
            metadata:
              name: simple-superset
            spec:
              image:
                productVersion: 6.1.0
              clusterConfig:
                credentialsSecret: superset-admin-credentials
                metadataDatabase:
                  postgresql:
                    host: superset-postgresql
                    database: superset
                    credentialsSecretName: superset-postgresql-credentials
              nodes:
                roleGroups:
                  default:
                    replicas: 1
            "#,
        )
        .expect("the test YAML should be valid");
        superset.metadata.generation = Some(generation);
        superset
    }

    fn stateful_set(replicas: i32, available_replicas: i32) -> StatefulSet {
        StatefulSet {
            spec: Some(StatefulSetSpec {
                replicas: Some(replicas),
                ..StatefulSetSpec::default()
            }),
            status: Some(StatefulSetStatus {
                available_replicas: Some(available_replicas),
                ..StatefulSetStatus::default()
            }),
            ..StatefulSet::default()
        }
    }

    fn condition(
        conditions: &[ClusterCondition],
        type_: ClusterConditionType,
    ) -> &ClusterCondition {
        conditions
            .iter()
            .find(|condition| condition.type_ == type_)
            .expect("the condition should be set")
    }

    #[test]
    fn successful_reconciliation_sets_the_observed_generation_and_the_operator_version() {
        let status = build_status(&superset(2), vec![stateful_set(1, 1)], vec![]);

        assert_eq!(Some(2), status.observed_generation);
        assert_eq!(
            Some(built_info::PKG_VERSION),
            status.reconciled_by_operator_version.as_deref()
        );
        assert_eq!(
            ClusterConditionStatus::True,
            condition(&status.conditions, ClusterConditionType::Available).status
        );
    }

    #[test]
    fn paused_reconciliation_keeps_the_operator_version() {
        let mut superset = superset(1);
        superset.status = Some(SupersetClusterStatus {
            reconciled_by_operator_version: Some("previous-version".to_owned()),
            ..SupersetClusterStatus::default()
        });
        superset.metadata.generation = Some(2);
        superset
            .spec
            .cluster_config
            .cluster_operation
            .reconciliation_paused = true;

        let status = build_status(&superset, vec![stateful_set(1, 1)], vec![]);

        assert_eq!(Some(2), status.observed_generation);
        assert_eq!(
            Some("previous-version"),
            status.reconciled_by_operator_version.as_deref()
        );
    }

    #[test]
    fn status_is_unchanged_if_nothing_changed() {
        let mut superset = superset(1);
        superset.status = Some(build_status(&superset, vec![stateful_set(1, 1)], vec![]));

        let status = build_status(&superset, vec![stateful_set(1, 1)], vec![]);

        assert_eq!(superset.status, Some(status));
    }

    #[test]
    fn cluster_without_stateful_sets_is_not_available() {
        let status = build_status(&superset(1), vec![], vec![]);

        assert_eq!(
            ClusterConditionStatus::False,
            condition(&status.conditions, ClusterConditionType::Available).status
        );
    }
}
