package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Checks the settings of every mapper of this type at startup and logs the ones that cannot work.
 *
 * <p>Keycloak gives a custom identity provider mapper no say when an administrator saves it, so a
 * destination organization that is missing or not linked would otherwise only show up at the next
 * login. This check never fails the startup: it only logs.
 */
final class MapperConfigCheck {

    private static final Logger LOG = Logger.getLogger(MapperConfigCheck.class);

    private MapperConfigCheck() {}

    static void checkAllMappers(KeycloakSession session) {
        RealmModel previous = session.getContext().getRealm();
        try {
            List<RealmModel> realms =
                    session.realms().getRealmsStream().collect(Collectors.toList());
            for (RealmModel realm : realms) {
                checkRealm(session, realm);
            }
        } catch (RuntimeException e) {
            LOG.warn("Could not check the settings of the OIDC group mappers", e);
        } finally {
            session.getContext().setRealm(previous);
        }
    }

    private static void checkRealm(KeycloakSession session, RealmModel realm) {
        try {
            // The identity provider and organization providers work on the realm in the context.
            session.getContext().setRealm(realm);
            List<IdentityProviderMapperModel> mappers =
                    session.identityProviders()
                            .getMappersStream()
                            .filter(mapper ->
                                    GroupOIDCMapper.PROVIDER_ID.equals(
                                            mapper.getIdentityProviderMapper()))
                            .collect(Collectors.toList());

            for (IdentityProviderMapperModel mapper : mappers) {
                for (String problem : problems(session, mapper, mappers)) {
                    MapperWarnings.warnOnce(realm, mapper, problem);
                }
            }
        } catch (RuntimeException e) {
            LOG.warnf(e, "Could not check the OIDC group mappers of realm '%s'", realm.getName());
        }
    }

    private static List<String> problems(
            KeycloakSession session,
            IdentityProviderMapperModel mapper,
            List<IdentityProviderMapperModel> mappers) {
        List<String> problems =
                new ArrayList<>(GroupOIDCMapper.ignoredSettings(mapper.getConfig()));

        if (OrganizationGroupSync.targetsOrganization(mapper)) {
            IdentityProviderModel idp =
                    session.identityProviders().getByAlias(mapper.getIdentityProviderAlias());
            String problem =
                    OrganizationGroupSync.resolveDestination(
                                    session,
                                    OrganizationGroupSync.destinationAlias(mapper.getConfig()),
                                    idp)
                            .problem();
            if (problem != null) {
                problems.add(problem);
            }

            String shared = sharedDestination(mapper, mappers);
            if (shared != null) {
                problems.add(shared);
            }
        }
        return problems;
    }

    /**
     * Describes the other mappers on the same identity provider that target the same organization
     * as {@code mapper}, or returns {@code null} when there are none. Each mapper removes the
     * groups its own claim no longer lists, so two such mappers can undo each other, and the result
     * depends on the order in which they run.
     */
    static String sharedDestination(
            IdentityProviderMapperModel mapper, List<IdentityProviderMapperModel> mappers) {
        String alias = OrganizationGroupSync.destinationAlias(mapper.getConfig());
        if (alias == null) {
            return null;
        }

        List<String> others =
                mappers.stream()
                        .filter(other -> !Objects.equals(other.getId(), mapper.getId()))
                        .filter(other ->
                                Objects.equals(
                                        other.getIdentityProviderAlias(),
                                        mapper.getIdentityProviderAlias()))
                        .filter(other ->
                                alias.equals(
                                        OrganizationGroupSync.destinationAlias(other.getConfig())))
                        .map(IdentityProviderMapperModel::getName)
                        .sorted()
                        .collect(Collectors.toList());
        if (others.isEmpty()) {
            return null;
        }
        return "mapper(s) '"
                + String.join("', '", others)
                + "' on the same identity provider also target organization '"
                + alias
                + "'. Only one mapper per identity provider and organization is supported: their"
                + " group removals can undo each other.";
    }
}
