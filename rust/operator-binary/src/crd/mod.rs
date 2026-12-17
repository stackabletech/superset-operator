use std::{ops::Deref, str::FromStr};

use serde::{Deserialize, Serialize};
use stackable_operator::{
    commons::{
        affinity::StackableAffinity,
        cache::UserInformationCache,
        cluster_operation::ClusterOperation,
        opa::OpaConfig,
        product_image_selection::ProductImage,
        resources::{
            CpuLimitsFragment, MemoryLimitsFragment, NoRuntimeLimits, NoRuntimeLimitsFragment,
            Resources, ResourcesFragment,
        },
    },
    config::{fragment::Fragment, merge::Merge},
    constant,
    crd::containerdebug::{default_containerdebug_config, v1alpha1::ContainerdebugConfig},
    deep_merger::ObjectOverrides,
    k8s_openapi::apimachinery::pkg::api::resource::Quantity,
    kube::{CustomResource, ResourceExt},
    memory::{BinaryMultiple, MemoryQuantity},
    product_logging::{self, spec::Logging},
    role_utils::GenericRoleConfig,
    schemars::{self, JsonSchema},
    shared::time::Duration,
    status::condition::{ClusterCondition, HasStatusCondition},
    v2::{
        builder::pod::container::EnvVarName,
        config_overrides::KeyValueConfigOverrides,
        flask_config_writer::{FlaskAppConfigOptions, PythonType},
        role_utils::{GenericCommonConfig, Role, RoleGroup},
        types::{
            common::Port,
            kubernetes::{
                ConfigMapName, ContainerName, ListenerClassName, ListenerName, SecretKey,
            },
            operator::{ClusterName, RoleName},
        },
    },
    versioned::versioned,
};
use strum::{Display, EnumIter, EnumString};

use crate::crd::{
    databases::{
        CeleryBrokerConnection, CeleryResultsBackendConnection, MetadataDatabaseConnection,
    },
    v1alpha2::SupersetRoleConfig,
};

// Default listener class used by the rolegroup listener.
constant!(pub DEFAULT_LISTENER_CLASS: ListenerClassName = "cluster-internal");

/// Default listener class used by the rolegroup listener (the serde default of
/// `SupersetRoleConfig::listener_class`).
fn default_listener_class() -> ListenerClassName {
    DEFAULT_LISTENER_CLASS.clone()
}

pub mod affinity;
pub mod authentication;
pub mod authorization;
mod conversions;
pub mod databases;
pub mod druidconnection;

pub const FIELD_MANAGER: &str = "superset-operator";
pub const APP_NAME: &str = "superset";
pub const STACKABLE_CONFIG_DIR: &str = "/stackable/config";
pub const STACKABLE_LOG_CONFIG_DIR: &str = "/stackable/log_config";
pub const PYTHONPATH: &str = "/stackable/app/pythonpath";
pub const MAX_LOG_FILES_SIZE: MemoryQuantity = MemoryQuantity {
    value: 10.0,
    unit: BinaryMultiple::Mebi,
};

// The Flask `SECRET_KEY` env var is sourced from the auto-generated Secret. Superset requires the
// env var name to equal the Secret data key, so both constants use the value `SECRET_KEY`
// (asserted in `test_constants`).
constant!(pub SECRET_KEY_ENV: EnvVarName = "SECRET_KEY");
constant!(pub INTERNAL_SECRET_SECRET_KEY: SecretKey = "SECRET_KEY");

/// Env-var prefix for the metadata database connection credentials (e.g. `METADATA_DATABASE_*`).
pub const METADATA_DATABASE_ENV_PREFIX: &str = "METADATA";

// Name of the container env var holding the Mapbox API key, read by `superset_config.py`, and the
// key under which the user-provided Secret holds it.
constant!(pub MAPBOX_API_KEY_ENV: EnvVarName = "MAPBOX_API_KEY");
constant!(pub MAPBOX_API_KEY_SECRET_KEY: SecretKey = "connections.mapboxApiKey");

pub const APP_PORT_NAME: &str = "http";
pub const APP_PORT: Port = Port(8088);
pub const METRICS_PORT_NAME: &str = "metrics";
pub const METRICS_PORT: Port = Port(9102);

const DEFAULT_NODE_GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_minutes_unchecked(2);

pub type SupersetRoleType = Role<
    v1alpha2::SupersetConfigFragment,
    v1alpha2::SupersetConfigOverrides,
    SupersetRoleConfig,
    GenericCommonConfig,
>;

pub type SupersetRoleGroupType = RoleGroup<
    v1alpha2::SupersetConfigFragment,
    GenericCommonConfig,
    v1alpha2::SupersetConfigOverrides,
>;

#[derive(Display, EnumIter, EnumString)]
#[strum(serialize_all = "SCREAMING_SNAKE_CASE")]
pub enum SupersetConfigOptions {
    SecretKey,
    SqlalchemyDatabaseUri,
    StatsLogger,
    RowLimit,
    MapboxApiKey,
    OauthProviders,
    SupersetWebserverTimeout,
    LoggingConfigurator,
    AuthType,
    AuthUserRegistration,
    AuthUserRegistrationRole,
    AuthRolesSyncAtLogin,
    AuthLdapServer,
    AuthLdapBindUser,
    AuthLdapBindPassword,
    AuthLdapSearch,
    AuthLdapSearchFilter,
    AuthLdapUidField,
    AuthLdapGroupField,
    AuthLdapFirstnameField,
    AuthLdapLastnameField,
    AuthLdapEmailField,
    AuthLdapAllowSelfSigned,
    AuthLdapTlsDemand,
    AuthLdapTlsCertfile,
    AuthLdapTlsKeyfile,
    AuthLdapTlsCacertfile,
    CustomSecurityManager,
    AuthOpaRequestUrl,
    AuthOpaPackage,
    AuthOpaRule,
    AuthOpaCacheMaxEntries,
    AuthOpaCacheTtlInSec,
    // Flask AppBuilder (currently) requires this to be set, even if not used,
    // otherwise the web UI cannot be used,
    RecaptchaPublicKey,
}

#[versioned(
    // The From impls between v1alpha1 and v1alpha2 are hand-written in `conversions.rs`
    version(name = "v1alpha1", skip(from)),
    version(name = "v1alpha2"),
    crates(
        kube_core = "stackable_operator::kube::core",
        kube_client = "stackable_operator::kube::client",
        k8s_openapi = "stackable_operator::k8s_openapi",
        schemars = "stackable_operator::schemars",
        versioned = "stackable_operator::versioned"
    )
)]
pub mod versioned {
    /// A Superset cluster stacklet. This resource is managed by the Stackable operator for Apache Superset.
    /// Find more information on how to use it and the resources that the operator generates in the
    /// [operator documentation](DOCS_BASE_URL_PLACEHOLDER/superset/).
    #[versioned(crd(
        doc = "A Superset cluster stacklet. This resource is managed by the Stackable operator for Apache Superset.",
        group = "superset.stackable.tech",
        plural = "supersetclusters",
        shortname = "superset",
        status = "v1alpha2::SupersetClusterStatus",
        namespaced,
    ))]
    #[derive(Clone, CustomResource, Debug, Deserialize, JsonSchema, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SupersetClusterSpec {
        // no doc - docs in the struct.
        pub image: ProductImage,

        /// Settings that affect all roles and role groups.
        /// The settings in the `clusterConfig` are cluster wide settings that do not need to be configurable at role or role group level.
        pub cluster_config: SupersetClusterConfig,

        /// Cluster operations like pause reconciliation or cluster stop.
        //
        // It used to be located at `.spec.clusterConfig.clusterOperation` (as it was wrongly placed).
        #[versioned(added(in = "v1alpha2"))]
        #[serde(default)]
        pub cluster_operation: ClusterOperation,

        // no doc - docs in the struct.
        #[serde(default)]
        pub object_overrides: ObjectOverrides,

        // no doc - docs in the struct.
        pub nodes: SupersetRoleType,

        // no doc - docs in the struct.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub workers: Option<SupersetRoleType>,

        // no doc - docs in the struct.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub beat: Option<SupersetRoleType>,
    }

    // TODO: move generic version to op-rs?
    #[derive(Clone, Debug, Deserialize, JsonSchema, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SupersetRoleConfig {
        #[serde(flatten)]
        pub common: GenericRoleConfig,

        /// This field controls which [ListenerClass](https://docs.stackable.tech/home/nightly/listener-operator/listenerclass.html) is used to expose the webserver.
        #[serde(default = "default_listener_class")]
        pub listener_class: ListenerClassName,
    }

    #[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, Merge, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SupersetConfigOverrides {
        #[serde(default, rename = "superset_config.py")]
        pub superset_config_py: KeyValueConfigOverrides,
    }

    #[derive(Clone, Debug, Deserialize, JsonSchema, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SupersetClusterConfig {
        /// List of AuthenticationClasses used to authenticate users.
        #[serde(default)]
        pub authentication: Vec<authentication::v1alpha1::SupersetClientAuthenticationDetails>,

        /// Authorization options for Superset.
        ///
        /// Currently only role assignment is supported. This means that roles are assigned to users in
        /// OPA but, due to the way Superset is implemented, the database also needs to be updated
        /// to reflect these assignments.
        /// Therefore, user roles and permissions must already exist in the Superset database before
        /// they can be assigned to a user.
        /// Warning: Any user roles assigned with the Superset UI are discarded.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub authorization: Option<v1alpha2::SupersetAuthorization>,

        /// Configure the database where Superset stores all its internal metadata.
        pub metadata_database: MetadataDatabaseConnection,

        /// Connection information for the celery backend database.
        /// Only works if `workers` (and `beat`) roles are set.
        ///
        /// Ignored otherwise.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub celery_results_backend: Option<CeleryResultsBackendConnection>,

        /// Connection information for the celery broker queue.
        ///
        /// Only works if `workers` (and `beat`) roles are set.
        /// Ignored otherwise.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub celery_broker: Option<CeleryBrokerConnection>,

        /// The name of the Secret object containing the admin user credentials.
        /// Read the
        /// [getting started guide first steps](DOCS_BASE_URL_PLACEHOLDER/superset/getting_started/first_steps)
        /// to find out more.
        #[versioned(changed(in = "v1alpha2", previous_name = "credentials_secret"))]
        pub credentials_secret_name: String,

        /// Cluster operations like pause reconciliation or cluster stop.
        ///
        /// Moved to `.spec.clusterOperation` in v1alpha2.
        #[versioned(removed(in = "v1alpha2"))]
        #[serde(default)]
        pub cluster_operation: ClusterOperation,

        /// The name of a Secret object.
        /// The Secret should contain a key `connections.mapboxApiKey`.
        /// This is the API key required for map charts to work that use mapbox.
        /// The token should be in the JWT format.
        #[versioned(changed(in = "v1alpha2", previous_name = "mapbox_secret"))]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mapbox_secret_name: Option<String>,

        /// Name of the Vector aggregator [discovery ConfigMap](DOCS_BASE_URL_PLACEHOLDER/concepts/service_discovery).
        /// It must contain the key `ADDRESS` with the address of the Vector aggregator.
        /// Follow the [logging tutorial](DOCS_BASE_URL_PLACEHOLDER/tutorials/logging-vector-aggregator)
        /// to learn how to configure log aggregation with Vector.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub vector_aggregator_config_map_name: Option<ConfigMapName>,
    }

    #[derive(Clone, Debug, Fragment, JsonSchema, PartialEq)]
    #[fragment_attrs(
        derive(
            Clone,
            Debug,
            Default,
            Deserialize,
            Merge,
            JsonSchema,
            PartialEq,
            Serialize
        ),
        serde(rename_all = "camelCase")
    )]
    pub struct SupersetConfig {
        /// Row limit when requesting chart data. Corresponds to ROW_LIMIT.
        pub row_limit: Option<i32>,

        /// Maximum time period a Superset request can take before timing out. This
        /// setting affects the maximum duration a query to an underlying datasource
        /// can take. If you get timeout errors before your query returns the result
        /// you may need to increase this timeout. Corresponds to
        /// SUPERSET_WEBSERVER_TIMEOUT.
        pub webserver_timeout: Option<u32>,

        /// CPU and memory limits for Superset pods
        #[fragment_attrs(serde(default))]
        pub resources: Resources<v1alpha2::SupersetStorageConfig, NoRuntimeLimits>,

        #[fragment_attrs(serde(default))]
        pub logging: Logging<v1alpha2::Container>,

        #[fragment_attrs(serde(default))]
        pub affinity: StackableAffinity,

        #[fragment_attrs(serde(default))]
        pub containerdebug: ContainerdebugConfig,

        /// Time period Pods have to gracefully shut down, e.g. `30m`, `1h` or `2d`. Consult the operator documentation for details.
        #[fragment_attrs(serde(default))]
        pub graceful_shutdown_timeout: Option<Duration>,
    }

    #[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SupersetAuthorization {
        pub role_mapping_from_opa: v1alpha2::SupersetOpaRoleMappingConfig,
    }

    #[derive(Clone, Deserialize, Serialize, Eq, JsonSchema, Debug, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub struct SupersetOpaRoleMappingConfig {
        #[serde(flatten)]
        pub opa: OpaConfig,

        /// Configuration for an Superset internal cache for calls to OPA
        #[serde(default)]
        pub cache: UserInformationCache,
    }

    #[allow(clippy::derive_partial_eq_without_eq)]
    #[derive(Clone, Debug, Default, JsonSchema, PartialEq, Fragment)]
    #[fragment_attrs(
        allow(clippy::derive_partial_eq_without_eq),
        derive(
            Clone,
            Debug,
            Default,
            Deserialize,
            Merge,
            JsonSchema,
            PartialEq,
            Serialize
        ),
        serde(rename_all = "camelCase")
    )]
    pub struct SupersetStorageConfig {}

    #[derive(
        Clone,
        Debug,
        Deserialize,
        Display,
        Eq,
        EnumIter,
        JsonSchema,
        Ord,
        PartialEq,
        PartialOrd,
        Serialize,
    )]
    #[serde(rename_all = "kebab-case")]
    #[strum(serialize_all = "kebab-case")]
    pub enum Container {
        Superset,
        Vector,
    }

    #[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SupersetClusterStatus {
        #[serde(default)]
        pub conditions: Vec<ClusterCondition>,
    }
}

impl Default for v1alpha2::SupersetRoleConfig {
    fn default() -> Self {
        v1alpha2::SupersetRoleConfig {
            listener_class: default_listener_class(),
            common: Default::default(),
        }
    }
}

constant!(NODE_ROLE_NAME: RoleName = "node");
constant!(WORKER_ROLE_NAME: RoleName = "worker");
constant!(BEAT_ROLE_NAME: RoleName = "beat");

#[derive(Clone, Debug, EnumIter, EnumString, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd)]
pub enum SupersetRole {
    Node,
    Worker,
    Beat,
}

impl Deref for SupersetRole {
    type Target = RoleName;

    fn deref(&self) -> &Self::Target {
        match self {
            SupersetRole::Node => &NODE_ROLE_NAME,
            SupersetRole::Worker => &WORKER_ROLE_NAME,
            SupersetRole::Beat => &BEAT_ROLE_NAME,
        }
    }
}

impl From<SupersetRole> for RoleName {
    fn from(value: SupersetRole) -> Self {
        RoleName::clone(&value)
    }
}

impl From<&SupersetRole> for RoleName {
    fn from(value: &SupersetRole) -> Self {
        RoleName::clone(value)
    }
}

/// The name of the group listener for the Node role, which serves the web UI.
/// All Node role groups use this listener so that only one load balancer is needed.
///
/// The returned ListenerName is a lowercase RFC 1035 label name (checked by a unit test).
pub fn node_role_group_listener_name(cluster_name: &ClusterName) -> ListenerName {
    const _: () = assert!(
        ClusterName::MAX_LENGTH + 1 /* dash */ + RoleName::MAX_LENGTH <= ListenerName::MAX_LENGTH,
        "The string `<cluster_name>-<role_name>` must not exceed the limit of Listener names."
    );
    // Both halves are RFC 1123 labels joined by a dash, which is a valid RFC 1123 subdomain.
    let _ = ClusterName::IS_RFC_1123_SUBDOMAIN_NAME;
    let _ = RoleName::IS_RFC_1123_LABEL_NAME;

    ListenerName::from_str(&format!(
        "{cluster_name}-{node_role_name}",
        node_role_name = NODE_ROLE_NAME.as_ref()
    ))
    .expect("The role listener name is a valid Listener name.")
}

// Typed container names. They must match the strum `Display` (kebab-case) of the
// `v1alpha2::Container` variants, which is pinned by a unit test.
constant!(SUPERSET_CONTAINER_NAME: ContainerName = "superset");
constant!(VECTOR_CONTAINER_NAME: ContainerName = "vector");

impl v1alpha2::Container {
    /// The typed container name of this variant.
    pub fn name(&self) -> &'static ContainerName {
        match self {
            v1alpha2::Container::Superset => &SUPERSET_CONTAINER_NAME,
            v1alpha2::Container::Vector => &VECTOR_CONTAINER_NAME,
        }
    }
}

impl FlaskAppConfigOptions for SupersetConfigOptions {
    fn python_type(&self) -> PythonType {
        match self {
            SupersetConfigOptions::SecretKey => PythonType::Expression,
            SupersetConfigOptions::SqlalchemyDatabaseUri => PythonType::Expression,
            SupersetConfigOptions::StatsLogger => PythonType::Expression,
            SupersetConfigOptions::RowLimit => PythonType::IntLiteral,
            SupersetConfigOptions::MapboxApiKey => PythonType::Expression,
            SupersetConfigOptions::OauthProviders => PythonType::Expression,
            SupersetConfigOptions::SupersetWebserverTimeout => PythonType::IntLiteral,
            SupersetConfigOptions::LoggingConfigurator => PythonType::Expression,
            SupersetConfigOptions::AuthType => PythonType::Expression,
            SupersetConfigOptions::AuthUserRegistration => PythonType::BoolLiteral,
            // Going to be an expression as we default it from env, if and only if opa is used
            SupersetConfigOptions::AuthUserRegistrationRole => PythonType::StringLiteral,
            SupersetConfigOptions::AuthRolesSyncAtLogin => PythonType::BoolLiteral,
            SupersetConfigOptions::AuthLdapServer => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapBindUser => PythonType::Expression,
            SupersetConfigOptions::AuthLdapBindPassword => PythonType::Expression,
            SupersetConfigOptions::AuthLdapSearch => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapSearchFilter => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapUidField => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapGroupField => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapFirstnameField => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapLastnameField => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapEmailField => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapAllowSelfSigned => PythonType::BoolLiteral,
            SupersetConfigOptions::AuthLdapTlsDemand => PythonType::BoolLiteral,
            SupersetConfigOptions::AuthLdapTlsCertfile => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapTlsKeyfile => PythonType::StringLiteral,
            SupersetConfigOptions::AuthLdapTlsCacertfile => PythonType::StringLiteral,
            // Configuration options used by CustomOpaSecurityManager
            SupersetConfigOptions::CustomSecurityManager => PythonType::Expression,
            SupersetConfigOptions::AuthOpaRequestUrl => PythonType::StringLiteral,
            SupersetConfigOptions::AuthOpaPackage => PythonType::StringLiteral,
            SupersetConfigOptions::AuthOpaRule => PythonType::StringLiteral,
            SupersetConfigOptions::AuthOpaCacheMaxEntries => PythonType::IntLiteral,
            SupersetConfigOptions::AuthOpaCacheTtlInSec => PythonType::IntLiteral,
            // Flask AppBuilder (currently) requires this option to be set (even if empty).
            // If we set it to a string, the user cannot then get it from an expression in
            // configOverrides. So we make it an expression, but will need to manually quote the
            // empty string as a default.
            SupersetConfigOptions::RecaptchaPublicKey => PythonType::Expression,
        }
    }
}

impl v1alpha2::SupersetConfig {
    pub(crate) fn default_config(
        cluster_name: &str,
        role: &SupersetRole,
        opa_config: Option<&OpaConfig>,
    ) -> v1alpha2::SupersetConfigFragment {
        match role {
            SupersetRole::Node => v1alpha2::SupersetConfigFragment {
                resources: ResourcesFragment {
                    cpu: CpuLimitsFragment {
                        min: Some(Quantity("300m".to_owned())),
                        max: Some(Quantity("1200m".to_owned())),
                    },
                    memory: MemoryLimitsFragment {
                        limit: Some(Quantity("2Gi".to_owned())),
                        runtime_limits: NoRuntimeLimitsFragment {},
                    },
                    storage: v1alpha2::SupersetStorageConfigFragment {},
                },
                logging: product_logging::spec::default_logging(),
                affinity: affinity::get_affinity(cluster_name, role, opa_config),
                containerdebug: default_containerdebug_config(),
                graceful_shutdown_timeout: Some(DEFAULT_NODE_GRACEFUL_SHUTDOWN_TIMEOUT),
                row_limit: None,
                webserver_timeout: None,
            },
            SupersetRole::Worker => v1alpha2::SupersetConfigFragment {
                resources: ResourcesFragment {
                    cpu: CpuLimitsFragment {
                        min: Some(Quantity("1000m".to_owned())),
                        max: Some(Quantity("2000m".to_owned())),
                    },
                    memory: MemoryLimitsFragment {
                        limit: Some(Quantity("4Gi".to_owned())),
                        runtime_limits: NoRuntimeLimitsFragment {},
                    },
                    storage: v1alpha2::SupersetStorageConfigFragment {},
                },
                logging: product_logging::spec::default_logging(),
                // Only the web server (node) is known to request the role mapping from OPA, so
                // workers and beat get no affinity to the OPA Pods.
                affinity: affinity::get_affinity(cluster_name, role, None),
                containerdebug: default_containerdebug_config(),
                graceful_shutdown_timeout: Some(DEFAULT_NODE_GRACEFUL_SHUTDOWN_TIMEOUT),
                row_limit: None,
                webserver_timeout: None,
            },
            SupersetRole::Beat => v1alpha2::SupersetConfigFragment {
                resources: ResourcesFragment {
                    cpu: CpuLimitsFragment {
                        min: Some(Quantity("100m".to_owned())),
                        max: Some(Quantity("500m".to_owned())),
                    },
                    memory: MemoryLimitsFragment {
                        limit: Some(Quantity("1Gi".to_owned())),
                        runtime_limits: NoRuntimeLimitsFragment {},
                    },
                    storage: v1alpha2::SupersetStorageConfigFragment {},
                },
                logging: product_logging::spec::default_logging(),
                // Only the web server (node) is known to request the role mapping from OPA, so
                // workers and beat get no affinity to the OPA Pods.
                affinity: affinity::get_affinity(cluster_name, role, None),
                containerdebug: default_containerdebug_config(),
                graceful_shutdown_timeout: Some(DEFAULT_NODE_GRACEFUL_SHUTDOWN_TIMEOUT),
                row_limit: None,
                webserver_timeout: None,
            },
        }
    }
}

impl HasStatusCondition for v1alpha2::SupersetCluster {
    fn conditions(&self) -> Vec<ClusterCondition> {
        match &self.status {
            Some(status) => status.conditions.clone(),
            None => vec![],
        }
    }
}

impl v1alpha2::SupersetCluster {
    pub fn shared_secret_key_secret_name(&self) -> String {
        format!("{}-secret-key", self.name_any())
    }

    /// The connection to the metadata database.
    pub fn metadata_database(&self) -> &MetadataDatabaseConnection {
        &self.spec.cluster_config.metadata_database
    }

    pub fn get_role(&self, role: &SupersetRole) -> Option<&SupersetRoleType> {
        match role {
            // The `nodes` role is required by the CRD; `Option` is kept for the signature shared
            // with the genuinely optional Celery roles.
            SupersetRole::Node => Some(&self.spec.nodes),
            SupersetRole::Worker => self.spec.workers.as_ref(),
            SupersetRole::Beat => self.spec.beat.as_ref(),
        }
    }

    pub fn get_opa_config(&self) -> Option<&v1alpha2::SupersetOpaRoleMappingConfig> {
        self.spec
            .cluster_config
            .authorization
            .as_ref()
            .map(|a| &a.role_mapping_from_opa)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use stackable_operator::versioned::test_utils::RoundtripTestData;
    use strum::IntoEnumIterator;

    use super::{
        BEAT_ROLE_NAME, ClusterName, DEFAULT_LISTENER_CLASS, INTERNAL_SECRET_SECRET_KEY,
        MAPBOX_API_KEY_ENV, MAPBOX_API_KEY_SECRET_KEY, NODE_ROLE_NAME, SECRET_KEY_ENV,
        SUPERSET_CONTAINER_NAME, VECTOR_CONTAINER_NAME, WORKER_ROLE_NAME, v1alpha1, v1alpha2,
    };
    use crate::crd::node_role_group_listener_name;

    /// The typed container names returned by `name` must agree with the strum `Display` of
    /// `v1alpha2::Container`, which the logging configuration still uses as the per-container key.
    #[test]
    fn container_names_match_display() {
        for container in v1alpha2::Container::iter() {
            assert_eq!(container.name().to_string(), container.to_string());
        }
    }

    #[test]
    fn test_constants() {
        // Test that dereferencing the constants does not panic.
        let _ = *DEFAULT_LISTENER_CLASS;
        let _ = *NODE_ROLE_NAME;
        let _ = *WORKER_ROLE_NAME;
        let _ = *BEAT_ROLE_NAME;
        let _ = *SUPERSET_CONTAINER_NAME;
        let _ = *VECTOR_CONTAINER_NAME;
        let _ = *SECRET_KEY_ENV;
        let _ = *INTERNAL_SECRET_SECRET_KEY;
        let _ = *MAPBOX_API_KEY_ENV;
        let _ = *MAPBOX_API_KEY_SECRET_KEY;

        // Superset requires the `SECRET_KEY` env var name to equal the Secret data key.
        let secret_key_env: &str = SECRET_KEY_ENV.as_ref();
        let internal_secret_secret_key: &str = INTERNAL_SECRET_SECRET_KEY.as_ref();
        assert_eq!(secret_key_env, internal_secret_secret_key);
    }

    #[test]
    fn group_listener_name_is_rfc_1035_label_name() {
        // Every ClusterName is a valid RFC 1035 label name, so we use just some string with maximum
        // length.
        let _ = ClusterName::IS_RFC_1035_LABEL_NAME;
        let cluster_name = ClusterName::from_str(&"a".repeat(ClusterName::MAX_LENGTH))
            .expect("is a valid ClusterName");

        let group_listener_name = node_role_group_listener_name(&cluster_name);
        assert!(
            stackable_operator::validation::is_lowercase_rfc_1035_label(
                group_listener_name.as_ref()
            )
            .is_ok()
        );
    }

    /// Roundtrip test data in the v1alpha2 layout. Versions with a different layout adapt it
    /// before deserializing.
    fn shared_roundtrip_test_data() -> Vec<serde_json::Value> {
        stackable_operator::utils::yaml_from_str_singleton_map(indoc::indoc! {r#"
              - image:
                  productVersion: 1.2.3
                  pullPolicy: IfNotPresent
                clusterOperation:
                  reconciliationPaused: false
                  stopped: true
                clusterConfig:
                  credentialsSecretName: superset-admin-credentials
                  metadataDatabase:
                    postgresql:
                      host: superset-postgresql
                      database: superset
                      credentialsSecretName: superset-postgresql-credentials
                  authentication:
                    - authenticationClass: my-ldap
                  authorization:
                    roleMappingFromOpa:
                      configMapName: opa
                      package: superset
                  mapboxSecretName: superset-mapbox-api-key
                  vectorAggregatorConfigMapName: vector-aggregator-discovery
                nodes:
                  envOverrides:
                    COMMON_VAR: role-value
                    ROLE_VAR: role-value
                  config:
                    resources:
                      cpu:
                        min: 100m
                        max: "1"
                      memory:
                        limit: 1Gi
                    logging:
                      enableVectorAgent: true
                  configOverrides:
                    superset_config.py:
                      FILE_HEADER: |
                        COMMON_HEADER_VAR = role-value
                        ROLE_HEADER_VAR = role-value
                      FILE_FOOTER: |
                        ROLE_FOOTER_VAR = role-value
                  roleGroups:
                    default:
                      replicas: 1
                      configOverrides:
                        superset_config.py:
                          FILE_HEADER: |
                            COMMON_HEADER_VAR = "group-value"
                      envOverrides:
                        COMMON_VAR: group-value
                        GROUP_VAR: group-value
        "#})
        .expect("Failed to parse SupersetClusterSpec YAML")
    }

    impl RoundtripTestData for v1alpha1::SupersetClusterSpec {
        fn roundtrip_test_data() -> Vec<Self> {
            shared_roundtrip_test_data()
                .into_iter()
                .map(|mut spec| {
                    // In v1alpha1 the clusterOperation is part of the clusterConfig
                    let cluster_operation = spec
                        .as_object_mut()
                        .expect("SupersetClusterSpec must be an object")
                        .remove("clusterOperation");
                    if let Some(cluster_operation) = cluster_operation {
                        spec["clusterConfig"]["clusterOperation"] = cluster_operation;
                    }
                    // In v1alpha1 these clusterConfig fields have no `Name` suffix
                    let cluster_config = spec["clusterConfig"]
                        .as_object_mut()
                        .expect("clusterConfig must be an object");
                    for (v1alpha2_key, v1alpha1_key) in [
                        ("credentialsSecretName", "credentialsSecret"),
                        ("mapboxSecretName", "mapboxSecret"),
                    ] {
                        if let Some(value) = cluster_config.remove(v1alpha2_key) {
                            cluster_config.insert(v1alpha1_key.to_owned(), value);
                        }
                    }
                    serde_json::from_value(spec)
                        .expect("Failed to deserialize v1alpha1::SupersetClusterSpec")
                })
                .collect()
        }
    }

    impl RoundtripTestData for v1alpha2::SupersetClusterSpec {
        fn roundtrip_test_data() -> Vec<Self> {
            shared_roundtrip_test_data()
                .into_iter()
                .map(|spec| {
                    serde_json::from_value(spec)
                        .expect("Failed to deserialize v1alpha2::SupersetClusterSpec")
                })
                .collect()
        }
    }
}
