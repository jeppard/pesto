package eu.olympus.server.interfaces;

import java.security.PublicKey;

/**
 * The external interface for the IdP. This should be implemented
 * as a REST interface by all partial IdPs.
 */
public interface VirtualIdP {


	/**
	 * Return the  public key share for this IdP.
	 */
	public PublicKey getPublicKey();

}
