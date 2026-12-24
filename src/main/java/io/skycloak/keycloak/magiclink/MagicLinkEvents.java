package io.skycloak.keycloak.magiclink;

import java.util.UUID;

import org.keycloak.common.util.Time;
import org.keycloak.events.Event;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventStoreProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Keeps the magic-link success event in the realm's event store when the realm saves events with
 * Keycloak's default type list. Keycloak 26.8 dropped EXECUTE_ACTION_TOKEN from that list, which
 * would otherwise leave a successful Mode A sign-in without a magic-link record.
 */
final class MagicLinkEvents {

    private MagicLinkEvents() {
    }

    /** Sends the event as usual, then stores it directly if Keycloak itself would not. */
    static void success(KeycloakSession session, RealmModel realm, EventBuilder builder) {
        builder.success();
        boolean explicitTypes = realm.getEnabledEventTypesStream().findAny().isPresent();
        Event sent = builder.getEvent();
        if (sent.getType() == null
                || !shouldStoreDirectly(realm.isEventsEnabled(), explicitTypes,
                        sent.getType().isSaveByDefault())) {
            return;
        }
        EventStoreProvider store = session.getProvider(EventStoreProvider.class);
        if (store == null) {
            return;
        }
        Event copy = sent.clone();
        copy.setId(UUID.randomUUID().toString());
        copy.setTime(Time.currentTimeMillis());
        copy.setError(null);
        store.onEvent(copy);
    }

    // An explicit saved-types list is the admin's choice and is left alone.
    static boolean shouldStoreDirectly(boolean eventsEnabled, boolean explicitTypes,
                                       boolean savedByDefault) {
        return eventsEnabled && !explicitTypes && !savedByDefault;
    }
}
