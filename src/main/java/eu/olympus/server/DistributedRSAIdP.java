package eu.olympus.server;

import java.math.BigInteger;
import java.security.PublicKey;
import java.util.List;
import java.util.Map;

import eu.olympus.model.*;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.interfaces.Storage;
import eu.olympus.server.interfaces.VirtualIdP;

public class DistributedRSAIdP implements VirtualIdP {

	private PasswordHandler authenticationHandler;
	private ThresholdRSAJWTTokenGenerator tokenGenerator;
	
	public DistributedRSAIdP(Storage database, int id) throws Exception{
		authenticationHandler = new PasswordHandler(database);
		tokenGenerator = new ThresholdRSAJWTTokenGenerator();
	}
	
	public void setup(Object cryptoParams, List<ServerInfo> serverSetup) {
		RSASharedKey keyMaterial = (RSASharedKey)cryptoParams;
		BigInteger di = keyMaterial.getPrivateKey();
		BigInteger modulus = keyMaterial.getModulus();
		BigInteger exponent = keyMaterial.getPublicExponent();
		try {
			tokenGenerator.setupKey(di, modulus, exponent);
		} catch(Exception e) {
			e.printStackTrace();
			
		}
	}

	public void createUser(PasswordAuthentication creationData) throws UserCreationFailedException {
		authenticationHandler.createUser(creationData);
	}

	public void createUserAndProveId(PasswordAuthentication creationData, IdentityProof idProof) throws UserCreationFailedException {
		createUser(creationData);
		addAttributes(creationData.getUsername(), idProof);	
	}

	public String authenticate(PasswordAuthentication authenticationData, List<String> assertion){
		boolean valid = authenticationHandler.authenticate(authenticationData);
		if(valid) {
			try{
				Map<String, Attribute> assertions = authenticationHandler
						.validateAssertions(authenticationData.getUsername(), assertion);
				return tokenGenerator.generateToken(assertions);
			} catch(Exception e) {
				//Do some handling of un-instantiated calls to tokenGenerator
				e.printStackTrace();
				// TODO throw some proper exceptions instead
				return "Failed : IdP not initialized";
			}
		}
		return "Failed";
	}

	@Override
	public PublicKey getPublicKey() {
		return tokenGenerator.getPublicKey();
	}

	public void proveId(PasswordAuthentication authenticationData, IdentityProof idProof) throws UserCreationFailedException {
		if(authenticationHandler.authenticate(authenticationData)) {
			addAttributes(authenticationData.getUsername(), idProof);
		} else {
			throw new UserCreationFailedException();
		}
	}
	
	private void addAttributes(String username, IdentityProof idProof) throws UserCreationFailedException {
		authenticationHandler.addAttributes(username, idProof);
	}
	
}
