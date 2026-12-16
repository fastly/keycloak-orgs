package io.phasetwo.service.scim;

import fi.metatavu.keycloak.scim.server.organization.OrganizationScimServerProvider;
import fi.metatavu.keycloak.scim.server.organization.OrganizationScimServerProviderFactory;
import org.keycloak.Config.Scope;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

// Disabled for Fastly: keycloak-scim-server is a provided dependency not shipped in fst-keycloak.
public class PhasetwoOrganizationScimServerProviderFactory
    implements OrganizationScimServerProviderFactory {

  public static final String PROVIDER_ID = "default";

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public OrganizationScimServerProvider create(KeycloakSession session) {
    return new PhasetwoOrganizationScimServerProvider(session);
  }

  @Override
  public void init(Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
