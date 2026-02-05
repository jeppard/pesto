package eu.olympus.client;

import java.security.PublicKey;
import java.util.List;

import javax.ws.rs.client.Client;
import javax.ws.rs.client.ClientBuilder;
import javax.ws.rs.client.Entity;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;

import eu.olympus.model.IdentityProof;
import eu.olympus.model.PasswordAuthentication;
import eu.olympus.model.SerializedKey;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PasswordJWTIdP;
import eu.olympus.server.model.rest.PasswordAuthenticationAndClaim;
import eu.olympus.server.model.rest.PasswordAuthenticationAndIDProof;
import eu.olympus.util.KeySerializer;


/**
 * REST wrapper for the IdP
 *
 */
public class PasswordIdPRESTConnection extends PasswordJWTIdP {

	private String host;
	private Client client;
	
	/**
	 * Create a new rest connections to an IdP
	 * @param url includes port, eg. http://127.0.0.1:9090
	 */
	public PasswordIdPRESTConnection(String url) {
		super(null);
		this.host = url+"/idp/";
	    this.client = ClientBuilder.newClient();
	}
	
	@Override
	public void setup() {
	    client.target(host+"setup").request().post(Entity.entity(null, MediaType.APPLICATION_JSON));
	}

	@Override
	public PublicKey getPublicKey() {
		SerializedKey output = client.target(host+"getpublickey").request().get(SerializedKey.class);
		try {
			return KeySerializer.deSerialize(output);
		} catch(Exception e) {
			e.printStackTrace();
			return null;
		}
	}

	@Override
	public String authenticate(PasswordAuthentication authenticationData, List<String> assertion) {
		PasswordAuthenticationAndClaim data = new PasswordAuthenticationAndClaim((PasswordAuthentication)authenticationData, assertion);
	    String token = client.target(host+"authenticate").request().post(Entity.entity(data, MediaType.APPLICATION_JSON), String.class);
		return token;
	}

	@Override
	public void createUser(PasswordAuthentication creationData) throws UserCreationFailedException {
		try{
			Response response = client.target(host+"createuser").request().post(Entity.entity(creationData, MediaType.APPLICATION_JSON));
		    if(response.getStatus() != 204) {
		    	throw new UserCreationFailedException();
		    }
		} catch (Exception e) {
			throw new UserCreationFailedException(e);
		}
	}

	@Override
	public void createUserAndProveId(PasswordAuthentication creationData, IdentityProof idProof)
			throws UserCreationFailedException {
		try{
			// TODO Make data types generic
			PasswordAuthenticationAndIDProof passwordAuthenticationAndIDProof = new PasswordAuthenticationAndIDProof(creationData, idProof.toString());
			Response response = client.target(host+"createuserandprove").request().post(Entity.entity(passwordAuthenticationAndIDProof, MediaType.APPLICATION_JSON));
		    if(response.getStatus() != 200) {
		    	throw new UserCreationFailedException();
		    }
		} catch (Exception e) {
			throw new UserCreationFailedException(e);
		}
	}

	@Override
	public void proveId(PasswordAuthentication authenticationData, IdentityProof idProof) throws UserCreationFailedException {
		try{
			// TODO Make data types generic
			PasswordAuthenticationAndIDProof pwAndProof = new PasswordAuthenticationAndIDProof((PasswordAuthentication)authenticationData, idProof.toString());
			Response response = client.target(host+"prove").request().post(Entity.entity(pwAndProof, MediaType.APPLICATION_JSON));

		    if(response.getStatus() != 204) {
		    	throw new UserCreationFailedException();
		    }
		} catch (Exception e) {
			throw new UserCreationFailedException(e);
		}
	}



}
