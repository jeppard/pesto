package eu.olympus.server;

import java.math.BigInteger;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.Set;

import eu.olympus.model.Attribute;
import org.apache.milagro.amcl.BLS461.ECP2;

import eu.olympus.model.IdentityProof;
import eu.olympus.model.OPRFResponse;
import eu.olympus.model.RSASharedKey;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.interfaces.ServerCryptoModule;
import eu.olympus.server.interfaces.Storage;
import eu.olympus.server.interfaces.VirtualIdP;

public class PestoIdP implements VirtualIdP{

	private PestoAuthenticationHandler authenticationHandler;
	private ThresholdRSAJWTTokenGenerator tokenGenerator;
	private ServerCryptoModule cryptoModule;
	int nServers;

	public PestoIdP(Storage database, int id) throws Exception{
		if (database != null) {
			cryptoModule = new SoftwareServerCryptoModule(new SecureRandom());
			authenticationHandler = new PestoAuthenticationHandler(database, id, cryptoModule);
			tokenGenerator = new ThresholdRSAJWTTokenGenerator();
		}
	}


	
	
	public void setup(RSASharedKey keyMaterial, BigInteger[] blindings, BigInteger[] secrets, List<PestoIdP> serverSetup) {
		try {
			cryptoModule.setupServer(keyMaterial, blindings, secrets);
			authenticationHandler.setup(serverSetup);
			tokenGenerator.setupKey(keyMaterial.getPrivateKey(), keyMaterial.getModulus(), keyMaterial.getPublicExponent());
			nServers=serverSetup.size()+1;
		} catch(Exception e) {
			e.printStackTrace();
		}
	}
	
	public OPRFResponse performOPRF(String ssid, String username, ECP2 x) throws UserCreationFailedException, NoSuchAlgorithmException {
		return authenticationHandler.performOPRF(ssid, username, x);
	}

	public void addPartialServerSignature(String ssid, byte[] signature) {
		authenticationHandler.addPartialServerSignature(ssid, signature);
	}
	
	public byte[] finishRegistration(String username, PublicKey publicKey, byte[] signature, long salt, IdentityProof idProof) throws Exception {
		return authenticationHandler.finishRegistration(username, publicKey, signature, salt, idProof);
	}
	
	public String authenticate(String username, long salt, byte[] signature, List<String> assertion) throws Exception {
		boolean authenticated = authenticationHandler.authenticate(username, salt, signature);
		if(authenticated) {
			try{
				Map<String, Attribute> assertions = authenticationHandler
						.validateAssertions(username, assertion);
				return tokenGenerator.generateToken(assertions);
			} catch(Exception e) {
				//Do some handling of un-instantiated calls to tokenGenerator
				e.printStackTrace();
				return "Failed : IdP not initialized";
			}
		}
		return "Failed";
	}


	@Override
	public PublicKey getPublicKey() {
		return tokenGenerator.getPublicKey();
	}

	
	public void proveIdentity(String username, long salt, byte[] signature, IdentityProof idProof) throws Exception {
		boolean authenticated = authenticationHandler.authenticate(username, salt, signature);
		
		if(authenticated) {
			this.authenticationHandler.addAttributes(username, idProof);
		}

	}


}
