package com.wuerthit.keycloak.broker.oidc.mappers;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jboss.logging.Logger;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.RealmModel;

/**
 * Logs a problem of a mapper once per server run, not on every login.
 *
 * <p>The same problem shows up at startup and on each login of each user, so logging it every time
 * would flood the log. A problem that is fixed and comes back later is not logged again until the
 * next restart.
 */
final class MapperWarnings {

    private static final Logger LOG = Logger.getLogger(MapperWarnings.class);

    private static final Set<String> LOGGED = ConcurrentHashMap.newKeySet();

    private MapperWarnings() {}

    static void warnOnce(RealmModel realm, IdentityProviderMapperModel mapper, String problem) {
        if (LOGGED.add(mapper.getId() + '\n' + problem)) {
            LOG.warnf(
                    "Mapper '%s' on identity provider '%s' in realm '%s': %s",
                    mapper.getName(),
                    mapper.getIdentityProviderAlias(),
                    realm == null ? null : realm.getName(),
                    problem);
        }
    }
}
