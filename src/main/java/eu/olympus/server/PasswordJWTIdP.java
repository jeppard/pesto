package eu.olympus.server;

import java.security.PublicKey;
import java.util.List;
import java.util.Map;

import eu.olympus.model.Attribute;
import eu.olympus.model.IdentityProof;
import eu.olympus.model.PasswordAuthentication;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.interfaces.Storage;
import eu.olympus.server.interfaces.VirtualIdP;

public class PasswordJWTIdP implements VirtualIdP {

	private PasswordHandler authenticationHandler;
	private JWTTokenGenerator tokenGenerator;
	
	public PasswordJWTIdP(Storage database){
		if (database != null) {
			try{
				authenticationHandler = new PasswordHandler(database);
				tokenGenerator = new JWTTokenGenerator();
			}catch(Exception e) {
				e.printStackTrace();
				System.out.println("IdP failed to create Password handler"); //TODO Write to log
			}
		}
	}
	
	public void setup() throws Exception{
		tokenGenerator.generateKey();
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
