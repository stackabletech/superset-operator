# Changelog

## [Unreleased]

### Added

- Add the `config.containerdebug` field to roles and role groups ([#818]).

### Changed

- Bump `stackable-operator` to 0.124.0 ([#820]).
- All containers the operator creates now set `allowPrivilegeEscalation: false` and drop all
  capabilities, so product Pods meet the `restricted` Pod Security Standard ([#820]).
- Add `SupersetCluster` version `v1alpha2`, which is now the storage version ([#823]).
  `v1alpha1` is still served and objects are converted automatically by the conversion webhook,
  which requires the operator to maintain its CRDs (the default). Before upgrading, check that no
  `SupersetCluster` has a Warning event saying "SupersetCluster object is invalid" (or check the
  operator log). The conversion webhook cannot convert such an object, which makes reading all
  `SupersetCluster`s fail and stops the reconciliation of every Superset cluster.\
  In `v1alpha2`:
  - `spec.clusterConfig.clusterOperation` moved to `spec.clusterOperation`, matching all other
    operators.
  - `spec.clusterConfig.credentialsSecret` is renamed to `spec.clusterConfig.credentialsSecretName`.
  - `spec.clusterConfig.mapboxSecret` is renamed to `spec.clusterConfig.mapboxSecretName`.

### Fixed

- Fresh clusters created with `clusterOperation.reconciliationPaused` set to `true` no longer put
  the operator into an endless reconciliation loop ([#820]).
- The Superset, Celery worker and metrics containers now report the exit status of their process.
  Previously the status was discarded and the containers always exited `0`, so a crashed Superset
  was reported to Kubernetes as a clean exit ([#820]).
- A `SupersetCluster` with a non-ASCII `spec.image.productVersion` or custom image tag no longer
  crashes the operator. Resolving the product image panicked when it truncated the version label
  at a byte inside a multi-byte character, which put the operator into `CrashLoopBackOff` and
  stopped the reconciliation of every Superset cluster until the object was deleted. The object
  is now rejected with a reconciliation error ([#820]).

### Removed

- Remove the migration of random Secrets that SDP 26.3 and earlier created as immutable. It was
  only needed when upgrading from SDP 26.3 or earlier to 26.7 ([#820]).

[#818]: https://github.com/stackabletech/superset-operator/pull/818
[#820]: https://github.com/stackabletech/superset-operator/pull/820
[#823]: https://github.com/stackabletech/superset-operator/pull/823

## [26.7.1] - 2026-12-16

This release only contains dependency updates.

## [26.11.0] - 2026-11-20

## [26.11.0-rc1] - 2026-11-19

### Added

- Support floating tags for product images via the new `spec.image.stackableVersionPolicy` field
  ([#790]).
- Add `/ready` endpoint to the operator Deployment, which reports the CRD installation status ([#795]).
- The logs of the `containerdebug` process are now collected by the Vector agent and forwarded to
  the Vector aggregator ([#812]).
- Nodes now have a default affinity to the OPA Pods when the role mapping from OPA is configured ([#796]).

### Changed

- BREAKING: `spec.image.stackableVersion` must now be a full, valid semver version, e.g. `26.7.1`.
  Abbreviated values such as `26.7` are no longer accepted ([#790]).
- BREAKING: `spec.image.pullPolicy` now defaults to `IfNotPresent` for non-floating tags instead of
  always defaulting to `Always` ([#790]).
- Internal operator refactoring: introduce a build() step in the reconciler that
  assembles all relevant Kubernetes resources before anything is applied ([#756]).
- Bump stackable-operator to 0.121.0 ([#765], [#779], [#790], [#795], [#802]).
- The RBAC ServiceAccount and RoleBinding are now built with the operator-rs `v2::rbac`
  functions and carry the full set of recommended labels ([#761]).
- BREAKING: The `nodes` role is now required by the CRD; a SupersetCluster without it was
  previously accepted by the API server but reconciled to no `nodes` resources ([#761]).
- The reconciler now applies resources and derives the cluster status in discrete
  apply and update_status steps for the `controller` reconcile ([#772]).
- Environment variable overrides (`envOverrides`) are now applied after all environment
  variables set by the operator, whereas previously the operator's values always took
  precedence ([#779]).
- The role-level group `Listener` now carries the recommended labels for role resources;
  the `app.kubernetes.io/role-group: none` placeholder label is no longer set ([#779], [#809]).
- Make operations infallible where dependent on static inputs ([#785], [#788]).
- Internal operator refactoring: the validated cluster carries each role's configuration in its own
  typed fields instead of maps keyed by role, and only the node role carries a listener class and a
  group listener, so those are no longer optional fields that the worker and beat roles leave unset
  ([#791]).
- Support Vector 0.58.0 ([#800], [#804], [#805]).
- test: Update OPA to 1.20.2 in integration tests ([#803]).
- All pods now set `securityContext.seccompProfile.type` to `RuntimeDefault` ([#802]).
- Replace the unmaintained `serde_yaml` with `yaml_serde` ([#802]).
- The operator Deployment runs with a restricted security context and a read-only root filesystem, so it can be deployed into namespaces that enforce the `restricted` Pod Security Standard ([#807]).

### Removed

- The migration that copied the Flask `SECRET_KEY` from the credentials Secret (where SDP 26.3
  kept it, under `connections.secretKey`) into the operator-owned Secret. It was only needed for
  the upgrade from SDP 26.3 to 26.7, which has been released ([#772]).
- All product containers now run with `securityContext.runAsNonRoot` set to `true` to improve security ([#773]).

### Fixed

- Fix a longstanding problem of including empty `categories`, `shortNames` and `additionalPrinterColumns` in the CRDs,
  which could cause problems with GitOps tools (e.g. ArgoCD) reporting a diff in the custom resources.
  See [our internal issue](https://github.com/stackabletech/hdfs-operator/issues/626) and [the fix](https://github.com/kube-rs/kube/pull/2042) for details ([#773]).
- The operator now watches all resources that it creates and early-exits the reconcile action when the
  cluster is marked for deletion ([#781]).
- The `containerdebug` process writes its log file again. The operator set
  `CONTAINERDEBUG_LOG_DIRECTORY`, which containerdebug stopped reading in its version 0.2.0 when it
  moved to `stackable-telemetry`; the directory is now set via `FILE_LOG_DIRECTORY`. The file is
  rotated hourly and at most two files are kept, because rotation is opt-in ([#812]).

[#756]: https://github.com/stackabletech/superset-operator/pull/756
[#761]: https://github.com/stackabletech/superset-operator/pull/761
[#765]: https://github.com/stackabletech/superset-operator/pull/765
[#772]: https://github.com/stackabletech/superset-operator/pull/772
[#773]: https://github.com/stackabletech/superset-operator/pull/773
[#779]: https://github.com/stackabletech/superset-operator/pull/779
[#781]: https://github.com/stackabletech/superset-operator/pull/781
[#785]: https://github.com/stackabletech/superset-operator/pull/785
[#788]: https://github.com/stackabletech/superset-operator/pull/788
[#790]: https://github.com/stackabletech/superset-operator/pull/790
[#791]: https://github.com/stackabletech/superset-operator/pull/791
[#795]: https://github.com/stackabletech/superset-operator/pull/795
[#796]: https://github.com/stackabletech/superset-operator/pull/796
[#800]: https://github.com/stackabletech/superset-operator/pull/800
[#802]: https://github.com/stackabletech/superset-operator/pull/802
[#803]: https://github.com/stackabletech/superset-operator/pull/803
[#804]: https://github.com/stackabletech/superset-operator/pull/804
[#805]: https://github.com/stackabletech/superset-operator/pull/805
[#807]: https://github.com/stackabletech/superset-operator/pull/807
[#809]: https://github.com/stackabletech/superset-operator/pull/809
[#812]: https://github.com/stackabletech/superset-operator/pull/812

## [26.7.0] - 2026-07-21

## [26.7.0-rc1] - 2026-07-16

### Added

- Support for Async Queries via Celery. Two new roles, `worker` and `beat` ([#724]).
- Support for redis broker and results backend for celery workers in the CRD ([#724]).
- BREAKING: Add required CLI argument and env var to set the image repository used to construct final product image names: `IMAGE_REPOSITORY` (`--image-repository`), eg. `oci.example.org/my/namespace` ([#726]).

### Changed

- Bump stackable-operator to 0.113.3 ([#751]).
- Document Helm deployed RBAC permissions and remove unnecessary permissions ([#717]).
- BREAKING: `configOverrides` now only accepts the supported config file name `superset_config.py`. Previously arbitrary keys were silently accepted but ignored ([#719]).
- Bump `stackable-operator` to 0.111.1 and `kube` to 3.1.0 ([#719], [#726]).
- Support setting `clientAuthenticationMethod` for OIDC authentication. The value is passed through to the Flask-AppBuilder config as `token_endpoint_auth_method` ([#719]).
- BREAKING: Rename `EXPERIMENTAL_FILE_HEADER` and `EXPERIMENTAL_FILE_FOOTER` in `superset_config.py` for arbitrary Python code to `FILE_HEADER` and `FILE_FOOTER`  ([#719], [#721]).
- Use an internal Secret for the Superset `SECRET_KEY`.
  Going forward, the operator will automatically create the Secret in case it doesn't exist.
  If your `credentialsSecret` at the time of upgrading points at a Secret with `connection.secretKey`, we  will automatically migrate your existing `SECRET_KEY` to avoid interruptions ([#722], [#754]).
- BREAKING: Implement generic database connection.
  This means you need to replace your simple database connection string with a typed struct.
  This struct is consistent between different CRDs, so that you can easily copy/paste it between stacklets.
  More information can be found in the [Superset database documentation](https://docs.stackable.tech/home/nightly/superset/usage-guide/database-connections) for details ([#722], [#754]).
- Internal operator refactoring: introduce dereference() and validate() steps in the reconciler ([#731]).
- test: Bump vector-aggregator to 0.55.0, replace /graphql call with gRPC call ([#735]).
- BREAKING: Removed product-config machinery. This is a breaking change in terms of configuration.
￼ Users relying on the product-config `properties.yaml` file have to set these properties via the CRD.
  The `--product-config` CLI flag and `PRODUCT_CONFIG` env var are now no-ops ([#738]).

[#717]: https://github.com/stackabletech/superset-operator/pull/717
[#719]: https://github.com/stackabletech/superset-operator/pull/719
[#721]: https://github.com/stackabletech/superset-operator/pull/721
[#722]: https://github.com/stackabletech/superset-operator/pull/722
[#724]: https://github.com/stackabletech/superset-operator/pull/724
[#726]: https://github.com/stackabletech/superset-operator/pull/726
[#731]: https://github.com/stackabletech/superset-operator/pull/731
[#735]: https://github.com/stackabletech/superset-operator/pull/735
[#738]: https://github.com/stackabletech/superset-operator/pull/738
[#751]: https://github.com/stackabletech/superset-operator/pull/751
[#754]: https://github.com/stackabletech/superset-operator/pull/754

## [26.3.0] - 2026-03-16

## [26.3.0-rc1] - 2026-03-16

### Added

- Add conversion webhook ([#702]).
- Add support for Superset 6.0.0 ([#680], [#695]).
- Support objectOverrides using `.spec.objectOverrides`.
  See [objectOverrides concepts page](https://docs.stackable.tech/home/nightly/concepts/overrides/#object-overrides) for details ([#693]).

### Changed

- Bump stackable-operator to 0.108.0, snafu to 0.9, strum to 0.28 ([#706], [#708]).
- Gracefully shutdown all concurrent tasks by forwarding the SIGTERM signal ([#699]).
- Bump testing-tools to `0.3.0-stackable0.0.0-dev` ([#691]).

### Removed

- Remove support for Superset 4.0.2 and 4.1.2 ([#695]).

### Fixed

- Fix "404 page not found" error for the initial object list ([#708]).

[#680]: https://github.com/stackabletech/superset-operator/pull/680
[#691]: https://github.com/stackabletech/superset-operator/pull/691
[#693]: https://github.com/stackabletech/superset-operator/pull/693
[#695]: https://github.com/stackabletech/superset-operator/pull/695
[#699]: https://github.com/stackabletech/superset-operator/pull/699
[#702]: https://github.com/stackabletech/superset-operator/pull/702
[#706]: https://github.com/stackabletech/superset-operator/pull/706
[#708]: https://github.com/stackabletech/superset-operator/pull/708

## [25.11.0] - 2025-11-07

## [25.11.0-rc1] - 2025-11-06

### Added

- Add end-of-support checker which can be controlled with environment variables and CLI arguments ([#670]).
  - `EOS_CHECK_MODE` (`--eos-check-mode`) to set the EoS check mode. Currently, only "offline" is supported.
  - `EOS_INTERVAL` (`--eos-interval`) to set the interval in which the operator checks if it is EoS.
  - `EOS_DISABLED` (`--eos-disabled`) to disable the EoS checker completely.
- Helm: Allow Pod `priorityClassName` to be configured ([#664]).
- Add version `4.1.4` ([#669]).
- Add `prometheus.io/path|port|scheme` annotations to metrics service ([#671]).

### Changed

- Deprecate version `4.0.2` ([#666]).
- Bump stackable-operator to `0.100.1` ([#674]).

### Fixed

- Fix container not starting because Superset was starting too slow and was killed because a failing liveness probe.
  We now add a proper startup probe, which allows Superset to take longer to start up ([#654], [#663]).

[#654]: https://github.com/stackabletech/superset-operator/pull/654
[#663]: https://github.com/stackabletech/superset-operator/pull/663
[#664]: https://github.com/stackabletech/superset-operator/pull/664
[#666]: https://github.com/stackabletech/superset-operator/pull/666
[#669]: https://github.com/stackabletech/superset-operator/pull/669
[#670]: https://github.com/stackabletech/superset-operator/pull/670
[#671]: https://github.com/stackabletech/superset-operator/pull/671
[#674]: https://github.com/stackabletech/superset-operator/pull/674

## [25.7.0] - 2025-07-23

## [25.7.0-rc1] - 2025-07-18

### Added

- Adds new telemetry CLI arguments and environment variables ([#623]).
  - Use `--file-log-max-files` (or `FILE_LOG_MAX_FILES`) to limit the number of log files kept.
  - Use `--file-log-rotation-period` (or `FILE_LOG_ROTATION_PERIOD`) to configure the frequency of rotation.
  - Use `--console-log-format` (or `CONSOLE_LOG_FORMAT`) to set the format to `plain` (default) or `json`.
- BREAKING: Added listener support for Superset ([#625]).
- Add internal headless service in addition to the metrics service and move listener logic to listener.rs ([#644])
- Add RBAC rule to helm template for automatic cluster domain detection ([#646]).

### Changed

- BREAKING: Replace stackable-operator `initialize_logging` with stackable-telemetry `Tracing` ([#610], [#617], [#623]).
  - The console log level was set by `SUPERSET_OPERATOR_LOG`, and is now set by `CONSOLE_LOG_LEVEL`.
  - The file log level was set by `SUPERSET_OPERATOR_LOG`, and is now set by `FILE_LOG_LEVEL`.
  - The file log directory was set by `SUPERSET_OPERATOR_LOG_DIRECTORY`, and is now set
    by `FILE_LOG_DIRECTORY` (or via `--file-log-directory <DIRECTORY>`).
  - Replace stackable-operator `print_startup_string` with `tracing::info!` with fields.
- BREAKING: Inject the vector aggregator address into the vector config using the env var `VECTOR_AGGREGATOR_ADDRESS` instead
    of having the operator write it to the vector config ([#609]).
- test: Bump to Vector `0.46.1` ([#628]).
- test: Bump OPA to `1.4.2` ([#631]).
- Use versioned common structs ([#635]).
- BREAKING: Previously this operator would hardcode the UID and GID of the Pods being created to 1000/0, this has changed now ([#637])
  - The `runAsUser` and `runAsGroup` fields will not be set anymore by the operator
  - The defaults from the docker images itself will now apply, which will be different from 1000/0 going forward
  - This is marked as breaking because tools and policies might exist, which require these fields to be set
- Changed listener class to be role-only ([#643]).
- BREAKING: Bump stackable-operator to 0.94.0 and update other dependencies ([#646]).
  - The default Kubernetes cluster domain name is now fetched from the kubelet API unless explicitly configured.
  - This requires operators to have the RBAC permission to get nodes/proxy in the apiGroup "". The helm-chart takes care of this.
  - The CLI argument `--kubernetes-node-name` or env variable `KUBERNETES_NODE_NAME` needs to be set. The helm-chart takes care of this.
- The operator helm-chart now grants RBAC `patch` permissions on `events.k8s.io/events`,
  so events can be aggregated (e.g. "error happened 10 times over the last 5 minutes") ([#649]).

### Fixed

- Use `json` file extension for log files ([#615]).
- Fix a bug where changes to ConfigMaps that are referenced in the SupersetCluster spec didn't trigger a reconciliation ([#609]).
- Allow uppercase characters in domain names ([#646]).

## Removed

- Remove the `lastUpdateTime` field from the stacklet status ([#646]).
- Remove role binding to legacy service accounts ([#646]).

[#609]: https://github.com/stackabletech/superset-operator/pull/609
[#610]: https://github.com/stackabletech/superset-operator/pull/610
[#615]: https://github.com/stackabletech/superset-operator/pull/615
[#617]: https://github.com/stackabletech/superset-operator/pull/617
[#623]: https://github.com/stackabletech/superset-operator/pull/623
[#625]: https://github.com/stackabletech/superset-operator/pull/625
[#628]: https://github.com/stackabletech/superset-operator/pull/628
[#631]: https://github.com/stackabletech/superset-operator/pull/631
[#635]: https://github.com/stackabletech/superset-operator/pull/635
[#637]: https://github.com/stackabletech/superset-operator/pull/637
[#643]: https://github.com/stackabletech/superset-operator/pull/643
[#644]: https://github.com/stackabletech/superset-operator/pull/644
[#646]: https://github.com/stackabletech/superset-operator/pull/646
[#649]: https://github.com/stackabletech/superset-operator/pull/649

## [25.3.0] - 2025-03-21

### Added

- Run a `containerdebug` process in the background of each Superset container to collect debugging information ([#578]).
- Aggregate emitted Kubernetes events on the CustomResources ([#585]).
- Support OPA role mapping as optional custom security manager for Superset ([#582]).
- Support for version `4.1.1` ([#595]).

### Changed

- Bump `stackable-operator` to 0.87.0 ([#602]).
- Default to OCI for image metadata and product image selection ([#586]).

[#578]: https://github.com/stackabletech/superset-operator/pull/578
[#582]: https://github.com/stackabletech/superset-operator/pull/582
[#585]: https://github.com/stackabletech/superset-operator/pull/585
[#586]: https://github.com/stackabletech/superset-operator/pull/586
[#595]: https://github.com/stackabletech/superset-operator/pull/595
[#602]: https://github.com/stackabletech/superset-operator/pull/602

## [24.11.1] - 2025-01-10

### Fixed

- Fix OIDC endpoint construction in case the `rootPath` does have a trailing slash ([#569]).
- BREAKING: Use distinct ServiceAccounts for the Stacklets, so that multiple Stacklets can be
  deployed in one namespace. Existing Stacklets will use the newly created ServiceAccounts after
  restart ([#568]).

[#568]: https://github.com/stackabletech/superset-operator/pull/568
[#569]: https://github.com/stackabletech/superset-operator/pull/569

## [24.11.0] - 2024-11-18

### Added

- Allowing arbitrary python code as EXPERIMENTAL_FILE_HEADER and EXPERIMENTAL_FILE_FOOTER in superset_config.py ([#530]).
- The operator can now run on Kubernetes clusters using a non-default cluster domain.
  Use the env var `KUBERNETES_CLUSTER_DOMAIN` or the operator Helm chart property `kubernetesClusterDomain` to set a non-default cluster domain ([#549]).

### Changed

- Reduce CRD size from `472KB` to `45KB` by accepting arbitrary YAML input instead of the underlying schema for the following fields ([#528]):
  - `podOverrides`
  - `affinity`

### Fixed

- Invalid `SupersetCluster`, `DruidConnection` or `AuthenticationClass` objects don't stop the operator from reconciling ([#551]).

[#528]: https://github.com/stackabletech/superset-operator/pull/528
[#530]: https://github.com/stackabletech/superset-operator/pull/530
[#549]: https://github.com/stackabletech/superset-operator/pull/549
[#551]: https://github.com/stackabletech/superset-operator/pull/551

## [24.7.0] - 2024-07-24

### Added

- Support for versions `3.1.3` and `4.0.2` ([#509]).

### Changed

- Bump `stackable-operator` to 0.70.0, `product-config` to 0.7.0, and other dependencies ([#511]).

### Fixed

- Don't print Superset admin credentials during startup ([#483]).
- Fix entrypoint to not throw `prepare_signal_handlers: command not found` in case DB initialization fails ([#485]).
- Processing of corrupted log events fixed; If errors occur, the error
  messages are added to the log event ([#502]).

### Removed

- Removed unsupported versions `2.1.1`, `3.0.1` and `3.0.3` ([#509]).

[#483]: https://github.com/stackabletech/superset-operator/pull/483
[#485]: https://github.com/stackabletech/superset-operator/pull/485
[#502]: https://github.com/stackabletech/superset-operator/pull/502
[#509]: https://github.com/stackabletech/superset-operator/pull/509
[#511]: https://github.com/stackabletech/superset-operator/pull/511

## [24.3.0] - 2024-03-20

### Added

- Improved CRD docs ([#431]).
- Helm: support labels in values.yaml ([#448]).
- Add support for OpenID Connect ([#423]).
- Support versions `2.1.3`, `3.0.3`, `3.1.0` ([#457]).

### Changed

- Raise memory requests and limits for Superset pods to 2Gi ([#468]).

### Fixed

- BREAKING: Fixed various issues in the CRD structure. `clusterConfig.credentialsSecret` is now mandatory ([#429]).

### Removed

- Removed support for version `2.1.0` ([#457]).

[#423]: https://github.com/stackabletech/superset-operator/pull/423
[#429]: https://github.com/stackabletech/superset-operator/pull/429
[#431]: https://github.com/stackabletech/superset-operator/pull/431
[#448]: https://github.com/stackabletech/superset-operator/pull/448
[#457]: https://github.com/stackabletech/superset-operator/pull/457
[#468]: https://github.com/stackabletech/superset-operator/pull/468

## [23.11.0] - 2023-11-24

### Added

- Default stackableVersion to operator version ([#390]).
- Support PodDisruptionBudgets ([#407]).
- Added support for versions 2.1.1, 3.0.1 ([#415]).
- Support graceful shutdown ([#422]).

### Changed

- `vector` `0.26.0` -> `0.33.0` ([#391], [#415]).
- `operator-rs` `0.44.0` -> `0.55.0` ([#390], [#407], [#415]).
- BREAKING: Removed SupersetDB object, since it created some problems when reinstalling or upgrading a Superset cluster. Instead, the initialization of the database was moved to the startup phase of each Superset pod. To make sure the initialization does not run in parallel, the `PodManagementPolicy` was set to `OrderedReady` and liveness/readiness probes were added. The `.spec.clusterConfig.loadExamplesOnInit` option was removed from the CRD, because loading the examples at every startup caused problems in certain scenarios, e.g. after an upgrade from Superset 1.5.3 to 2.1.0 ([#396]).

### Fixed

- BREAKING: Rename Service port name from `superset` to `http` for consistency reasons. This change should normally not be breaking, as we only change the name, not the port. However, there might be some e.g. Ingresses that rely on the port name and need to be updated ([#394]).
- Fixed config override support ([#415]).

### Removed

- Removed support for versions 1.3.2, 1.4.1, 1.4.2, 1.5.1, 1.5.3, 2.0.1 ([#415]).

[#390]: https://github.com/stackabletech/superset-operator/pull/390
[#391]: https://github.com/stackabletech/superset-operator/pull/391
[#394]: https://github.com/stackabletech/superset-operator/pull/394
[#396]: https://github.com/stackabletech/superset-operator/pull/396
[#407]: https://github.com/stackabletech/superset-operator/pull/407
[#415]: https://github.com/stackabletech/superset-operator/pull/415
[#422]: https://github.com/stackabletech/superset-operator/pull/422

## [23.7.0] - 2023-07-14

### Added

- Added support for Superset versions `1.4.2`, `1.5.3`, `2.0.1` and `2.1.0` ([#362]).
- Generate OLM bundle for Release 23.4.0 ([#364]).
- Missing CRD defaults for `status.conditions` field ([#367]).
- Set explicit resources on all containers ([#371]).
- Support podOverrides ([#377]).

### Changed

- `operator-rs` `0.40.2` -> `0.44.0` ([#360], [#371], [#383]).
- Use 0.0.0-dev product images for testing ([#361]).
- Use testing-tools 0.2.0 ([#361]).
- Added kuttl test suites ([#373]).
- [BREAKING] Moved all top level config options to `clusterConfig`. Authentication is now provided via an array of AuthenticationClasses and additional properties ([#379]).

### Fixed

- Operator now errors out when `credentialsSecret` is missing ([#375]).
- Increase the size limit of the log volume ([#383]).

[#360]: https://github.com/stackabletech/superset-operator/pull/360
[#361]: https://github.com/stackabletech/superset-operator/pull/361
[#362]: https://github.com/stackabletech/superset-operator/pull/362
[#364]: https://github.com/stackabletech/superset-operator/pull/364
[#367]: https://github.com/stackabletech/superset-operator/pull/367
[#371]: https://github.com/stackabletech/superset-operator/pull/371
[#373]: https://github.com/stackabletech/superset-operator/pull/373
[#375]: https://github.com/stackabletech/superset-operator/pull/375
[#377]: https://github.com/stackabletech/superset-operator/pull/377
[#379]: https://github.com/stackabletech/superset-operator/pull/379
[#383]: https://github.com/stackabletech/superset-operator/pull/383

## [23.4.0] - 2023-04-17

### Added

- Log aggregation added ([#326]).
- Deploy default and support custom affinities ([#337]).
- Extend cluster resources for status and cluster operation (paused, stopped) ([#348])
- Cluster status conditions ([#349])

### Changed

- [BREAKING]: Support specifying Service type by moving `serviceType` (which was an experimental feature) to `clusterConfig.listenerClass`.
  This enables us to later switch non-breaking to using `ListenerClasses` for the exposure of Services.
  This change is breaking, because - for security reasons - we default to the `cluster-internal` `ListenerClass`.
  If you need your cluster to be accessible from outside of Kubernetes you need to set `clusterConfig.listenerClass`
  to `external-unstable` or `external-stable` ([#350]).
- `operator-rs` `0.31.0` -> `0.35.0` -> `0.40.2`  ([#322], [#326], [#352]).
- Bumped stackable image versions to "23.4.0-rc2" ([#322], [#326]).
- Fragmented `SupersetConfig` ([#323]).
- Restructured documentation ([#344]).
- Create `ServiceAccount` for Superset clusters. Use `build_rbac_resources()` from operator-rs ([#352])

[#322]: https://github.com/stackabletech/superset-operator/pull/322
[#323]: https://github.com/stackabletech/superset-operator/pull/323
[#326]: https://github.com/stackabletech/superset-operator/pull/326
[#337]: https://github.com/stackabletech/superset-operator/pull/337
[#344]: https://github.com/stackabletech/superset-operator/pull/344
[#348]: https://github.com/stackabletech/superset-operator/pull/348
[#349]: https://github.com/stackabletech/superset-operator/pull/349
[#350]: https://github.com/stackabletech/superset-operator/pull/350
[#352]: https://github.com/stackabletech/superset-operator/pull/352

## [23.1.0] - 2023-01-23

### Changed

- `operator-rs` `0.27.1` -> `0.31.0` ([#306], [#297], [#311])
- Fixed the RoleGroup `selector`. It was not used before. ([#306])
- Updated stackable image versions ([#295])
- [BREAKING] Use Product image selection instead of version ([#304])
  - `spec.version` has been replaced by `spec.image`
  - `spec.statsdExporterVersion` has been removed, the statsd-exporter is now part of the images itself
- Refactored LDAP authentication handling to use functionality from the `LdapAuthenticationProvider` ([#311])

[#306]: https://github.com/stackabletech/superset-operator/pull/306
[#295]: https://github.com/stackabletech/superset-operator/pull/295
[#297]: https://github.com/stackabletech/superset-operator/pull/297
[#304]: https://github.com/stackabletech/superset-operator/pull/304
[#311]: https://github.com/stackabletech/superset-operator/pull/311

## [0.7.0] - 2022-11-07

### Added

- CPU and memory limits are now configurable ([#273]).

### Changed

- Don't run init container as root and avoid chmod and chowning ([#300]).

[#273]: https://github.com/stackabletech/superset-operator/pull/273
[#300]: https://github.com/stackabletech/superset-operator/pull/300

## [0.6.0] - 2022-09-07

### Added

- Add temporary attribute to support using ClusterIP instead of NodePort service type ([#266]).

### Changed

- Include chart name when installing with a custom release name ([#227], [#228]).
- Orphaned resources are deleted ([#255]).
- `operator-rs` `0.22.0` -> `0.25.0` ([#255]).
- Make webserver timeout configurable. Increase default to 5m ([#247]).

[#227]: https://github.com/stackabletech/superset-operator/pull/227
[#228]: https://github.com/stackabletech/superset-operator/pull/228
[#247]: https://github.com/stackabletech/superset-operator/pull/247
[#255]: https://github.com/stackabletech/superset-operator/pull/255
[#266]: https://github.com/stackabletech/superset-operator/pull/266

## [0.5.0] - 2022-06-30

### Added

- Configuration option `rowLimit` added ([#173]).
- Configuration and environment overrides enabled ([#173]).
- Ability to add MAPBOX_API_KEY from secret added ([#178]).
- Update SupersetConfigOptions to include explicit config for MapboxApiKey ([#179])
- Add support for LDAP authentication ([#180])
- [BREAKING] Specifying the product version has been changed to adhere to
  [ADR018](https://docs.stackable.tech/home/contributor/adr/ADR018-product_image_versioning.html)
  instead of just specifying the product version you will now have to add the
  Stackable image version as well, so `version: 1.4.1` becomes (for example)
  `version: 1.4.1-stackable2.1.0` ([#207])
- Add support for Superset 1.5.1 ([#222]).

### Changed

- Required product image version changed to 2 ([#182]).
- DruidConnection namespace properties are optional now ([#187]).

### Fixed

- A DruidConnection was not established if the Druid instance was started after
  the Superset instance, this was fixed ([#187]).
- The correct secret key is used when upgrading the Superset database. This
  issue was introduced in [#173] ([#190]).

[#173]: https://github.com/stackabletech/superset-operator/pull/173
[#178]: https://github.com/stackabletech/superset-operator/pull/178
[#179]: https://github.com/stackabletech/superset-operator/pull/179
[#180]: https://github.com/stackabletech/superset-operator/pull/180
[#182]: https://github.com/stackabletech/superset-operator/pull/182
[#187]: https://github.com/stackabletech/superset-operator/pull/187
[#190]: https://github.com/stackabletech/superset-operator/pull/190
[#207]: https://github.com/stackabletech/superset-operator/pull/207
[#222]: https://github.com/stackabletech/superset-operator/pull/222

## [0.4.0] - 2022-04-05

### Added

- Reconciliation errors are now reported as Kubernetes events ([#132]).
- Add support for Superset 1.4.1 ([#135]).
- Use cli argument `watch-namespace` / env var `WATCH_NAMESPACE` to specify
  a single namespace to watch ([#138]).

### Changed

- `operator-rs` `0.9.0` -> `0.13.0` ([#132],[#138]).

[#132]: https://github.com/stackabletech/superset-operator/pull/132
[#135]: https://github.com/stackabletech/superset-operator/pull/135
[#138]: https://github.com/stackabletech/superset-operator/pull/138

## [0.3.0] - 2022-02-14

### Added

- Druid DB connections can now be configured in a custom resource ([#71]).
- BREAKING: Prometheus metrics enabled ([#128]); The `statsdExporterVersion`
  must be set in the cluster specification.

### Changed

- Shut down gracefully ([#70]).
- All dependencies upgraded. The upgrade to operator-rs 0.8.0 does not
  force the credentials secret to be set anymore in the custom resource
  but it is still required ([#82]).
- `operator-rs` `0.8.0` → `0.9.0` ([#71])

[#70]: https://github.com/stackabletech/superset-operator/pull/70
[#71]: https://github.com/stackabletech/superset-operator/pull/71
[#82]: https://github.com/stackabletech/superset-operator/pull/82
[#128]: https://github.com/stackabletech/superset-operator/pull/128

## [0.2.0] - 2021-12-17

### Changed

- Migrated to StatefulSet rather than direct Pod management ([#45]).

[#45]: https://github.com/stackabletech/superset-operator/pull/45

## [0.1.0] - 2021-12-06

### Added

- Initial implementation of the operator added. An admin user can be created in the Superset
  database with the Init command which takes the credentials from a secret ([#7], [#12], [#33]).

[#7]: https://github.com/stackabletech/superset-operator/pull/7
[#12]: https://github.com/stackabletech/superset-operator/pull/12
[#33]: https://github.com/stackabletech/superset-operator/pull/33
