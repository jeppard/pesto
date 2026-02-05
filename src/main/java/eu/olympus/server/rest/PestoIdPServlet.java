package eu.olympus.server.rest;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

import javax.servlet.ServletContext;
import javax.ws.rs.Consumes;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.MediaType;

import eu.olympus.model.IdentityProof;
import org.apache.commons.codec.binary.Base64;
import org.apache.milagro.amcl.BLS461.CONFIG_BIG;
import org.apache.milagro.amcl.BLS461.ECP2;

import eu.olympus.model.OPRFResponse;
import eu.olympus.model.SerializedKey;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PestoIdP;
import eu.olympus.server.model.rest.AddPartialSignatureRequest;
import eu.olympus.server.model.rest.FinishRegistrationRequest;
import eu.olympus.server.model.rest.OPRFRequest;
import eu.olympus.server.model.rest.OPRFRestResponse;
import eu.olympus.server.model.rest.PestoSetupParameters;
import eu.olympus.server.model.rest.SignatureAndClaim;
import eu.olympus.server.model.rest.SignatureAndIdProof;
import eu.olympus.util.KeySerializer;

@Path("/idp")
public class PestoIdPServlet{

	@Context ServletContext context;

	@Path("endpoints")
	@GET
	public String sayHi() {
		return "Token management: \n" +
				"POST setup \n" +
				"POST requestOPRF \n" +
				"POST addSignature \n" +
				"POST finishRegistration \n" +
				"GET getNonce \n" +
				"POST authenticate \n" +
				"GET publicKey \n" +
				"POST proveId \n====================== \n" +
				"PS Management: \n" +
				"POST setupabc \n" +
				"GET getShare \n" +
				"POST provePSProof";
	}
	
	@Path("setup")
	@POST
	@Consumes(MediaType.APPLICATION_JSON)
	public void setup(PestoSetupParameters params) throws Exception{
		PestoIdP idp = (PestoIdP) context.getAttribute("idp");
		try {
			List<PestoIdP> otherServers = new ArrayList<PestoIdP>();
			for(String s: params.getServerSetup()) {
				PestoIdP2IdPRESTConnection otherServer = new PestoIdP2IdPRESTConnection(s);
				otherServers.add(otherServer);
			}
			idp.setup(params.getSharedKey(), params.getBlindings().toArray(new BigInteger[1]),
					params.getSecrets().toArray(new BigInteger[1]), otherServers);
		} catch(Exception e) {
			e.printStackTrace();
		}
	}

	@Path("requestOPRF")
	@POST
	@Produces(MediaType.APPLICATION_JSON)
	@Consumes(MediaType.APPLICATION_JSON)
	public OPRFRestResponse requestOPRF(OPRFRequest request) throws NoSuchAlgorithmException, UserCreationFailedException {
		PestoIdP idp = (PestoIdP) context.getAttribute("idp");
		ECP2 element = ECP2.fromBytes(Base64.decodeBase64(request.getElement()));
		OPRFResponse resp = idp.performOPRF(request.getSsid(),
				request.getUsername(), element);
		byte[] fp12Bytes = new byte[12*CONFIG_BIG.MODBYTES];
		resp.getY().toBytes(fp12Bytes);
		return new OPRFRestResponse(resp.getSsid(), Base64.encodeBase64String(fp12Bytes));
	}

	@Path("addSignature")
	@POST
	@Consumes(MediaType.APPLICATION_JSON)
	public void addSignature(AddPartialSignatureRequest request) {
		PestoIdP idp = (PestoIdP) context.getAttribute("idp");
		idp.addPartialServerSignature(request.getSsid(), Base64.decodeBase64(request.getSignature()));
	}
	
	@Path("finishRegistration")
	@POST
	@Produces(MediaType.APPLICATION_JSON)
	@Consumes(MediaType.APPLICATION_JSON)
	public String finishRegistration(FinishRegistrationRequest request) throws Exception {
		PestoIdP idp = (PestoIdP) context.getAttribute("idp");
		IdentityProof proof = null;
		if(request.getIdProof() != null) {
			proof = new IdentityProof(request.getIdProof());
		}
		return Base64.encodeBase64String(idp.finishRegistration(request.getUsername(),
				KeySerializer.deSerialize(request.getPublicKey()), Base64.decodeBase64(request.getSignature()),
				request.getSalt(), proof));
	}

	@Path("authenticate")
	@POST
	@Produces(MediaType.APPLICATION_JSON)
	@Consumes(MediaType.APPLICATION_JSON)
	public String authenticate(SignatureAndClaim request) throws Exception {
		PestoIdP idp = (PestoIdP) context.getAttribute("idp");
		// TODO Modify input to include assertion for signing
		return idp.authenticate(request.getUsername(),
				request.getSaltIndex(), Base64.decodeBase64(request.getSignature()),
				request.getAssertion());
	}

	@Path("getpublickey")
	@GET
	@Produces(MediaType.APPLICATION_JSON)
	public SerializedKey getPublicKey() {
		PestoIdP idp = (PestoIdP) context.getAttribute("idp");
		return KeySerializer.serialize(idp.getPublicKey());
	}

	@Path("proveId")
	@POST
	//@Produces(MediaType.APPLICATION_JSON)
	@Consumes(MediaType.APPLICATION_JSON)
	public void proveId(SignatureAndIdProof request) throws Exception {
		PestoIdP idp = (PestoIdP) context.getAttribute("idp");
		idp.proveIdentity(request.getUsername(), request.getSaltIndex(),
			Base64.decodeBase64(request.getSignature()), new IdentityProof(request.getIdProof()));
	}


}