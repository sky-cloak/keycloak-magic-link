package io.skycloak.keycloak.magiclink;

import jakarta.ws.rs.core.UriBuilder;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.resources.admin.AdminRoot;
import org.keycloak.urls.UrlType;
import org.keycloak.util.TokenUtil;

/**
 * Mirrors the admin audience check of Keycloak's own admin REST API, so the issue and revoke endpoints
 * are never looser than the admin API beside them (ADR-0005).
 *
 * <p>Keycloak 26.8 added the {@code kc-admin-api} client scope and, unless the server option
 * {@code admin.audienceCheckEnabled} is turned off, accepts an admin token only when it carries both
 * that scope and the realm's admin API base URL as an audience. Older servers have neither, so the
 * check applies only where the server itself has it: the presence of Keycloak's admin audience mapper
 * tells the versions apart, and the server's own option decides whether it is on. There is no separate
 * switch in this extension.
 */
final class AdminApiAudience {

    /** The client scope that adds the admin API audience to a token. */
    static final String SCOPE = "kc-admin-api";

    private static final String MAPPER_CLASS = "org.keycloak.protocol.oidc.mappers.AdminApiAudienceMapper";

    private static final boolean SERVER_SUPPORTS_CHECK = serverSupportsCheck();

    private static final Logger LOG = Logger.getLogger(AdminApiAudience.class);

    private AdminApiAudience() {
    }

    /** Logs once at startup whether the server has the check and whether it is enforced here. */
    static void logStatus() {
        LOG.infof("admin API audience check: supported by this server=%s, enforced on issue and revoke=%s",
                SERVER_SUPPORTS_CHECK, enforced());
    }

    /** True when the running server applies the admin audience check to its own admin REST API. */
    static boolean enforced() {
        Boolean configured = Config.scope("admin").getBoolean("audienceCheckEnabled", true);
        return enforced(SERVER_SUPPORTS_CHECK, configured);
    }

    /** The check applies when the server has it and its option is on (the default when unset). */
    static boolean enforced(boolean serverSupportsCheck, Boolean configured) {
        return serverSupportsCheck && (configured == null || configured);
    }

    /** The audience Keycloak expects on an admin token for this realm: the realm's admin API base URL. */
    static String expected(KeycloakSession session, RealmModel realm) {
        UriBuilder base = session.getContext().getUri(UrlType.FRONTEND).getBaseUriBuilder();
        return AdminRoot.realmsUrl(base).path(realm.getName()).build().toString();
    }

    /** True when the token carries the admin API scope and the expected audience. */
    static boolean satisfied(AccessToken token, String audience) {
        return token != null
                && TokenUtil.hasScope(token.getScope(), SCOPE)
                && token.hasAudience(audience);
    }

    private static boolean serverSupportsCheck() {
        try {
            Class.forName(MAPPER_CLASS, false, AdminApiAudience.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError e) {
            return false;
        }
    }
}
