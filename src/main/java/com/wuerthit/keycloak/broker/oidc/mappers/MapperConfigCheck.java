package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.ArrayList;
import java.util.List;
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
                for (String problem : problems(session, mapper)) {
                    MapperWarnings.warnOnce(realm, mapper, problem);
                }
            }
        } catch (RuntimeException e) {
            LOG.warnf(e, "Could not check the OIDC group mappers of realm '%s'", realm.getName());
        }
    }

    private static List<String> problems(
            KeycloakSession session, IdentityProviderMapperModel mapper) {
        List<String> problems =
                new ArrayList<>(GroupOIDCMapper.ignoredSettings(mapper.getConfig()));

        if (OrganizationGroupSync.targetsOrganization(mapper)) {
            IdentityProviderModel idp =
                    session.identityProviders().getByAlias(mapper.getIdentityProviderAlias());
            String problem =
                    OrganizationGroupSync.organizationProblem(
                            session,
                            OrganizationGroupSync.destinationAlias(mapper.getConfig()),
                            idp);
            if (problem != null) {
                problems.add(problem);
            }
        }
        return problems;
    }
}
