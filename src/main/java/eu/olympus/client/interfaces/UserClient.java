package eu.olympus.client.interfaces;

import java.util.List;

import eu.olympus.model.IdentityProof;
import eu.olympus.model.Policy;
import eu.olympus.model.exceptions.UserCreationFailedException;

/**
 * The userclient is responsible for handling the users
 * cryptographic actions, eg. given a username and password
 * the userclient can communicate with the idp and produce
 * a signed assertion or other token allowing the user to
 * authenticate with a service provider.
 * 
 * The client implemented by this interface, should be 
 * lightweight and may also be implemented in JavaScript. This
 * Java implementation is mainly for testing purposes. 
 * 
 * THIS INTERFACE SHOULD BE FAIRLY STABLE AND SHOULD NOT BE MODIFIED
 * (except the identity proof, assertion and token classes)
 *
 */
public interface UserClient {

	
	/**
	 * Create a new user account on the IdPs.
	 * 
	 * @param username The username
	 * @param password The users password
	 * @throws UserCreationFailedException If the user was not created
	 */
	public void createUser(String username, String password) throws UserCreationFailedException;
	
	/**
	 * Create a user account and attach the attributes in
	 * the id proof to the account.
	 * 
	 * @param username The username
	 * @param password The users password
	 * @param identityProof Attributes to vet and attach to the account
	 * @throws UserCreationFailedException If the user was not created
	 */
	public void createUserAndProveIdentity(String username, String password, IdentityProof identityProof) throws UserCreationFailedException;

	/**
	 * Log in and attach the attributes in the id proof to the account.
	 * 
	 * @param username The username
	 * @param password The users password
	 * @param identityProof Attributes to vet and attach to the account
	 * @throws UserCreationFailedException
	 */
	public void proveIdentity(String username, String password,
			IdentityProof identityProof) throws UserCreationFailedException;
	
	/**
	 * Perform a login and obtain a signature on the presented assertion.
	 * this process may involve the combination of multiple signature
	 * shares
	 * 
	 * @param username The username
	 * @param password The users password
	 * @param policy The access policy
	 * @return Access token
	 * @throws Exception 
	 */
	public String authenticate(String username, String password, Policy policy);


}
