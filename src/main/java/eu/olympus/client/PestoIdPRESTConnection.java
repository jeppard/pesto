package eu.olympus.client;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.List;

import javax.ws.rs.client.Client;
import javax.ws.rs.client.ClientBuilder;
import javax.ws.rs.client.Entity;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;

import org.apache.commons.codec.binary.Base64;
import org.apache.milagro.amcl.BLS461.CONFIG_BIG;
import org.apache.milagro.amcl.BLS461.ECP2;
import org.apache.milagro.amcl.BLS461.FP12;

import eu.olympus.model.IdentityProof;
import eu.olympus.model.OPRFResponse;
import eu.olympus.util.KeySerializer;
import eu.olympus.model.RSASharedKey;
import eu.olympus.model.SerializedKey;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PestoIdP;
import eu.olympus.server.model.rest.FinishRegistrationRequest;
import eu.olympus.server.model.rest.OPRFRequest;
import eu.olympus.server.model.rest.OPRFRestResponse;
import eu.olympus.server.model.rest.PestoSetupParameters;
import eu.olympus.server.model.rest.SignatureAndClaim;
import eu.olympus.server.model.rest.SignatureAndIdProof;


/**
 * REST wrapper for the IdP
 *
 */
public class PestoIdPRESTConnection extends PestoIdP {

	protected String host;
	protected Client client;
	
	/**
	 * Create a new rest connections to an IdP
	 * @param url includes port, eg. http://127.0.0.1:9090
	 */
	public PestoIdPRESTConnection(String url) throws Exception {
		super(null, 0);
		
		this.host = url+"/idp/";
	    this.client = ClientBuilder.newClient();
	}
	

	public void setup(RSASharedKey sharedKey, BigInteger[] blindings, BigInteger[] secrets, List serverSetup) {
		PestoSetupParameters data = new PestoSetupParameters(sharedKey, Arrays.asList(blindings), Arrays.asList(secrets), serverSetup);
		Response reps = client.target(host+"setup").request().post(Entity.entity(data, MediaType.APPLICATION_JSON));
	}

	@Override
	public OPRFResponse performOPRF(String ssid, String username, ECP2 x) throws UserCreationFailedException, NoSuchAlgorithmException {
		byte[] rawBytes = new byte[CONFIG_BIG.MODBYTES*12];
		x.toBytes(rawBytes);
		OPRFRequest request = new OPRFRequest(ssid, username, Base64.encodeBase64String(rawBytes));
		OPRFRestResponse response = client.target(host+"requestOPRF").request().post(Entity.entity(request, MediaType.APPLICATION_JSON), OPRFRestResponse.class);
		FP12 y = OPRFRestResponse.getAsElement(Base64.decodeBase64(response.getElement()));
		OPRFResponse resp = new OPRFResponse(y, response.getSsid());
		return resp;
	}
	
	@Override
	public void addPartialServerSignature(String ssid, byte[] signature) {
		throw new RuntimeException("Not supported for clients");
	}
	
	@Override
	public byte[] finishRegistration(String username, PublicKey publicKey, byte[] signature, long salt, IdentityProof idProof) throws Exception {
		String proof = null;
		if(idProof != null) {
			proof = idProof.toString();
		}
		FinishRegistrationRequest request = new FinishRegistrationRequest(username, KeySerializer.serialize(publicKey), Base64.encodeBase64String(signature), salt, proof);
		try{
			String response = client.target(host+"finishRegistration").request().post(Entity.entity(request, MediaType.APPLICATION_JSON), String.class);
		    return Base64.decodeBase64(response);
		} catch (Exception e) {
			throw new UserCreationFailedException(e);
		}
	}
	
	@Override
	public String authenticate(String username, long salt, byte[] signature, List<String> assertion) throws Exception {
		SignatureAndClaim data = new SignatureAndClaim(username, salt, Base64.encodeBase64String(signature), assertion);
	    String token = client.target(host+"authenticate").request().post(Entity.entity(data, MediaType.APPLICATION_JSON), String.class);
		return token;
	}
	
	@Override
	public void proveIdentity(String username, long salt, byte[] signature, IdentityProof idProof) throws Exception {
		SignatureAndIdProof signatureAndProof = new SignatureAndIdProof(username, salt, Base64.encodeBase64String(signature), idProof.toString());
		try{
			Response response = client.target(host+"proveId").request().post(Entity.entity(signatureAndProof, MediaType.APPLICATION_JSON));

		    if(response.getStatus() != 204) {
		    	throw new UserCreationFailedException();
		    }
		} catch (Exception e) {
			throw new UserCreationFailedException(e);
		}

		
		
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
}
