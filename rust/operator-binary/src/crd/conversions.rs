use crate::crd::{v1alpha1, v1alpha2};

impl From<v1alpha1::SupersetClusterSpec> for v1alpha2::SupersetClusterSpec {
    fn from(old: v1alpha1::SupersetClusterSpec) -> Self {
        Self {
            image: old.image,
            cluster_config: v1alpha2::SupersetClusterConfig {
                authentication: old.cluster_config.authentication,
                authorization: old.cluster_config.authorization,
                metadata_database: old.cluster_config.metadata_database,
                celery_results_backend: old.cluster_config.celery_results_backend,
                celery_broker: old.cluster_config.celery_broker,
                // Relevant line
                credentials_secret_name: old.cluster_config.credentials_secret,
                // Relevant line
                mapbox_secret_name: old.cluster_config.mapbox_secret,
                vector_aggregator_config_map_name: old
                    .cluster_config
                    .vector_aggregator_config_map_name,
            },
            // Relevant line
            cluster_operation: old.cluster_config.cluster_operation,
            object_overrides: old.object_overrides,
            nodes: old.nodes,
            workers: old.workers,
            beat: old.beat,
        }
    }
}

impl From<v1alpha2::SupersetClusterSpec> for v1alpha1::SupersetClusterSpec {
    fn from(new: v1alpha2::SupersetClusterSpec) -> Self {
        Self {
            image: new.image,
            cluster_config: v1alpha1::SupersetClusterConfig {
                authentication: new.cluster_config.authentication,
                authorization: new.cluster_config.authorization,
                metadata_database: new.cluster_config.metadata_database,
                celery_results_backend: new.cluster_config.celery_results_backend,
                celery_broker: new.cluster_config.celery_broker,
                // Relevant line
                credentials_secret: new.cluster_config.credentials_secret_name,
                // Relevant line
                cluster_operation: new.cluster_operation,
                // Relevant line
                mapbox_secret: new.cluster_config.mapbox_secret_name,
                vector_aggregator_config_map_name: new
                    .cluster_config
                    .vector_aggregator_config_map_name,
            },
            object_overrides: new.object_overrides,
            nodes: new.nodes,
            workers: new.workers,
            beat: new.beat,
        }
    }
}
