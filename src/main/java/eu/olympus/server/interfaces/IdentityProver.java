package eu.olympus.server.interfaces;

import eu.olympus.model.IdentityProof;

public interface IdentityProver {

	public boolean isValid(IdentityProof proof);
}
