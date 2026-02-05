package eu.olympus.server.rest;

import javax.ws.rs.Consumes;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;

import com.google.protobuf.InvalidProtocolBufferException;
import eu.olympus.model.IdentityProof;
import eu.olympus.util.KeySerializer;
import eu.olympus.model.PasswordAuthentication;
import eu.olympus.model.SerializedKey;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PasswordJWTIdP;
import eu.olympus.server.model.rest.PasswordAuthenticationAndClaim;
import eu.olympus.server.model.rest.PasswordAuthenticationAndIDProof;
import eu.olympus.server.model.rest.ServerSetupParameters;

@Path("/idp")
public class PasswordIdPServlet{

	private PasswordJWTIdP idp = (PasswordJWTIdP)RESTIdPServer.getInstance().getIdP();
	
	@Path("setup")
	@POST
	public void setup() throws Exception{
		idp.setup();
	}

	@Path("getpublickey")
	@GET
	@Produces(MediaType.APPLICATION_JSON)
	public SerializedKey getPublicKey() {
		return KeySerializer.serialize(idp.getPublicKey());
	}


	@Path("createuser")
	@POST
	@Produces(MediaType.APPLICATION_JSON)
	@Consumes(MediaType.APPLICATION_JSON)
	public void createUser(PasswordAuthentication creationData) throws UserCreationFailedException {
		idp.createUser(creationData);
	}

	@Path("prove")
	@POST
	@Produces(MediaType.APPLICATION_JSON)
	@Consumes(MediaType.APPLICATION_JSON)
	public void proveId(PasswordAuthenticationAndIDProof creationData) throws UserCreationFailedException, InvalidProtocolBufferException {
		idp.proveId((PasswordAuthentication)creationData.getAuthenticationData(), new IdentityProof(creationData.getIdentityProof()));
	}
	
	
	@Path("createuserandprove")
	@POST	
	public void createUserAndProveId(PasswordAuthenticationAndIDProof creationData)
			throws UserCreationFailedException, InvalidProtocolBufferException {
		idp.createUserAndProveId(creationData.getAuthenticationData(), new IdentityProof(creationData.getIdentityProof()));

	}

	@Path("authenticate")
	@POST
	@Produces(MediaType.APPLICATION_JSON)
	@Consumes(MediaType.APPLICATION_JSON)
	public String authenticate(PasswordAuthenticationAndClaim authenticationData) throws Exception {
		// TODO Modify input to include assertion for signing
		return idp.authenticate((PasswordAuthentication)authenticationData.getAuthenticationData(), authenticationData.getClaim());
		//return idp.authenticate(authenticationData, assertion);
	}
}