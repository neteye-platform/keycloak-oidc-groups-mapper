# Keycloak OIDC Groups Mapper

A Keycloak identity provider mapper that turns a groups claim from an upstream
OIDC provider into real Keycloak groups, nested under a parent path so groups
from different providers cannot collide: two providers both emitting `admins`
become `/provider-a/admins` and `/provider-b/admins` instead of one shared
group.

Each claim value becomes one group name. Leading and trailing slashes are
dropped, and any other slash becomes `-`: `/acme/admins` becomes
`acme-admins`. Versions up to 1.3.7 turned the leading slash into `-` too
(`-acme-admins`).

Packaged as a jar that you drop into Keycloak's `providers` directory.

## Mapping groups into an organization

Each mapper can also send the groups to an
[organization](https://www.keycloak.org/docs/latest/server_admin/)
instead of the realm. Add one mapper per organization.

Use only one mapper per identity provider and organization. Each mapper removes
the groups that its own claim no longer lists, so two mappers on the same
identity provider and organization can undo each other, and the result depends
on the order in which they run. The startup check warns about this setup. The
same can happen across identity providers, but only for a user who is linked to
both: a login through one can remove a group that the mapper of the other gave.

The mapper form has these fields. Destination organization and Claim group
prefix appear only when the realm has at least one organization; reload the
form after you create the first one.

- **Claim for group array**: the token claim that holds the groups.
- **Override base groups path**: the parent path of the groups in the realm.
  Empty means the IdP alias. Used only when no destination organization is
  selected.
- **Destination organization**: `-` keeps the groups in the realm. An empty
  value, as saved by earlier versions, means the same. An organization alias
  sends them to the top level of that organization. The dropdown lists the
  organizations of the realm; reload the page to see new ones. An organization
  whose alias is `-` cannot be selected.
- **Claim group prefix**: the parent group in the claim that selects the
  organization, for example `acme` for `/acme/admins`. Only claim values under
  it are used, and it is removed from the name. Empty means the organization
  alias. Used only when Destination organization is selected.

With the destination organization `acme` and an empty prefix:

| Claim value | Organization group |
| --- | --- |
| `/acme/admins` or `acme/admins` | `admins` |
| `/acme/eu/admins` | `eu-admins` (a slash becomes `-`, as in the realm) |
| `acme2/admins`, `other`, `acme` | none: not under the prefix |

Rules:

- The identity provider must be linked to the organization. Otherwise the
  mapper skips the groups and logs a warning.
- If the token claims at least one value under the prefix and the user is not
  a member of the organization, the mapper adds the user. It uses the
  membership type of the link (managed or unmanaged). It does not check the
  automatic membership setting of the link or the organization domains: the
  claim decides. Keycloak's own first broker login step skips users whose
  email domain does not match the organization domains, so without this the
  groups would not be created. The mapper never removes a membership.
- If a top-level group with the claimed name already exists in the
  organization, the mapper uses it. So you can create standard groups, such as
  `admin` or `viewer`, in every organization. The identity provider can put
  users into any top-level group of the organization that the token names.
- The mapper marks the groups it joins with its id, in the
  `oidc-group-mapper.managed-by` group attribute. On later logins it removes the
  user from the groups with its mark that the token no longer claims. This also
  removes memberships an administrator added by hand to those groups, as for
  the groups under the base path in the realm. Memberships in all other groups
  stay. Removal needs sync mode `FORCE`, as for the realm.
- A group that grants admin roles is joined only when the identity provider
  allows admin role mapping, as for Keycloak's own group mappers.
- Two first logins at the same moment that claim the same new group can race:
  one of them can fail and must log in again. Mapping into the realm has the
  same limit.
- Keycloak does not let a custom mapper check its settings on save. Settings
  that cannot work (an unknown, disabled or unlinked organization, or a field
  ignored for the chosen destination) are logged as warnings at startup, or at
  the first login that meets them. Each warning is logged once per server run.

## Build and test

```sh
mvn clean package   # jar in target/
mvn test            # unit tests, no containers, seconds
mvn verify          # also integration tests, needs a container runtime
```

Requires the JDK the pom pins in `java.version`. `mvn verify` starts a real
Keycloak via Testcontainers, so it needs Docker or Podman available; `mvn test`
does not.

Without a local JDK, `scripts/test.sh` takes the same goals and runs Maven in a
container, handing it the host's container socket so the integration tests
still work. It uses local Maven when there is one, so it is safe to use either
way — the pre-commit formatting hook goes through it for that reason.

```sh
scripts/test.sh                  # clean verify
scripts/test.sh test             # unit tests only
scripts/test.sh spotless:apply   # fix formatting
```

## Layout

```text
src/main/java/.../mappers/
  GroupOIDCMapper.java          the SPI: config properties, importNewUser / updateBrokeredUser
  GroupOIDCMapperUtil.java      realm destination: path building and group creation
  OrganizationGroupSync.java    organization destination: prefix, groups, markers
  MapperConfigCheck.java        startup warnings about settings that cannot work
  MapperWarnings.java           logs each mapper problem once per server run
  GroupOIDCMapperConstant.java  config property names
src/main/resources/META-INF/services/
  org.keycloak.broker.provider.IdentityProviderMapper   <- registers the SPI

src/test/java/.../mappers/
  GroupOIDCMapperUtilTest.java  unit tests on the path logic
  OrganizationGroupSyncTest.java unit tests on the prefix logic and settings
  GroupOIDCMapperIT.java        integration tests against a real Keycloak
  support/                      mock OIDC provider, admin API, login driver
```

Adding a config property means touching `GroupOIDCMapperConstant` and
`getConfigProperties()` in `GroupOIDCMapper`. That method builds the list on
every call, because the destination organization dropdown depends on the realm
being edited.

## Releasing

To release, update `<version>` in `pom.xml` and merge the change to `main`. The
workflow reads that version. If a GitHub Release for `vX.Y.Z` already exists,
the workflow does nothing. Otherwise it builds the jar, attests its build
provenance, retains an existing tag only if it points to the built commit or
creates a missing one, then creates the GitHub Release with the jar and a
`SHA256SUMS` file.

To verify a downloaded jar:

```sh
sha256sum -c SHA256SUMS
gh attestation verify keycloak-oidc-group-mapper-X.Y.Z.jar \
  --repo neteye-platform/keycloak-oidc-groups-mapper
```

Keycloak itself is pinned by the `keycloak.version` property, which drives both
the compile dependencies and the container image the tests run against.

## License

Dual-licensed under [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your
option. Security issues: [SECURITY.md](SECURITY.md).
