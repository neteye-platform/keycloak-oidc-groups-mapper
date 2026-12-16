# Keycloak OIDC Groups Mapper

A Keycloak identity provider mapper that turns a groups claim from an upstream
OIDC provider into real Keycloak groups, nested under a parent path so groups
from different providers cannot collide: two providers both emitting `admins`
become `/provider-a/admins` and `/provider-b/admins` instead of one shared
group.

Packaged as a jar that you drop into Keycloak's `providers` directory. The jar
has two mapper types:

- **OIDC Group Path Mapper** (provider ID `oidc-group-mapper`): the groups go
  to the realm, below a parent path.
- **OIDC Organization Group Mapper** (provider ID
  `oidc-organization-group-mapper`): the groups go to the top level of an
  organization.

## OIDC Group Path Mapper

The form has these fields:

- **Claim for group array**: the token claim that holds the groups.
- **Override base groups path**: the parent path of the groups in the realm.
  Empty means the IdP alias.

Each claim value becomes one group name below the parent path. A slash in a
value becomes `-`, so `team/sub` becomes `team-sub`.

## OIDC Organization Group Mapper

This mapper sends the groups to an
[organization](https://www.keycloak.org/docs/latest/server_admin/). Add one
mapper per organization. The form has these fields, from source to target:

- **Claim for group array**: the token claim that holds the groups.
- **Claim group prefix**: the parent group in the claim that selects the
  organization, for example `acme` for `/acme/admins`. Only claim values under
  it are used, and it is removed from the name. Empty means the organization
  alias.
- **Organization**: the organization that gets the groups, at its top level.
  The dropdown lists only the organizations linked to the identity provider.

The "Add mapper" list of an identity provider offers this mapper type only when
organizations are enabled in the realm and the identity provider is linked to
at least one organization. It also offers the type when the identity provider
already has a mapper of this type, so that the admin console can still open
that mapper. If there is then no organization to list, the form shows a note
in place of the dropdown: a mapper saved now does nothing.

With the organization `acme` and an empty prefix:

| Claim value | Organization group |
| --- | --- |
| `/acme/admins` or `acme/admins` | `admins` |
| `/acme/eu/admins` | `eu-admins` (a slash becomes `-`) |
| `acme2/admins`, `other`, `acme` | none: not under the prefix |

Use only one mapper per identity provider and organization. Each mapper removes
the groups that its own claim no longer lists, so two mappers on the same
identity provider and organization can undo each other, and the result depends
on the order in which they run. The startup check warns about this setup. The
same can happen across identity providers, but only for a user who is linked to
both: a login through one can remove a group that the mapper of the other gave.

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
  removes memberships an administrator added by hand to those groups, as the
  realm mapper does below its parent path. Memberships in all other groups
  stay. Removal needs sync mode `FORCE`.
- A group that grants admin roles is joined only when the identity provider
  allows admin role mapping, as for Keycloak's own group mappers.
- Two first logins at the same moment that claim the same new group can race:
  one of them can fail and must log in again. The realm mapper has the same
  limit.
- Keycloak does not let a custom mapper check its settings on save. The admin
  console selects the first organization of the list, but the admin REST API
  can save any value, and a link can be removed later. Settings that cannot
  work (no organization, an unknown, disabled or unlinked organization, or two
  mappers on one identity provider and organization) are logged as warnings at
  startup, or at the first login that meets them. Each warning is logged once
  per server run.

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
  AbstractGroupClaimMapper.java    shared: IdPs, sync modes, claim reading
  GroupOIDCMapper.java             realm mapper type: form, login hooks
  GroupOIDCMapperUtil.java         realm mapper: path building and group creation
  OrganizationGroupOIDCMapper.java organization mapper type: form, login hooks
  OrganizationGroupSync.java       organization mapper: membership, groups
  MapperConfigCheck.java           startup warnings about settings that cannot work
  MapperWarnings.java              logs each mapper problem once per server run
  GroupOIDCMapperConstant.java     config property names
src/main/resources/META-INF/services/
  org.keycloak.broker.provider.IdentityProviderMapper   <- registers both types

src/test/java/.../mappers/
  GroupOIDCMapperUtilTest.java     unit tests on the path logic
  OrganizationGroupSyncTest.java   unit tests on the prefix logic and settings
  GroupOIDCMapperIT.java           integration tests against a real Keycloak
  support/                         mock OIDC provider, admin API, login driver
```

Adding a config property means touching `GroupOIDCMapperConstant` and
`getConfigProperties()` in the mapper type. In `OrganizationGroupOIDCMapper`,
that method builds the list on every call, because the organization dropdown
depends on the realm being edited.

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
