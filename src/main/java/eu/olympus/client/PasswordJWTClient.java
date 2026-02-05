package eu.olympus.client;

import java.util.LinkedList;
import java.util.List;

import eu.olympus.client.interfaces.UserClient;
import eu.olympus.model.IdentityProof;
import eu.olympus.model.PasswordAuthentication;
import eu.olympus.model.Policy;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PasswordJWTIdP;

public class PasswordJWTClient implements UserClient {

	private List<PasswordJWTIdP> servers;
	
	public PasswordJWTClient(List<PasswordJWTIdP> servers) {
		this.servers = servers;
	}

	@Override
	public void createUser(String username, String password) throws UserCreationFailedException {
		servers.get(0).createUser(new PasswordAuthentication(username, password));
	}

	@Override
	public void createUserAndProveIdentity(String username, String password, IdentityProof identityProof) throws UserCreationFailedException {
		servers.get(0).createUserAndProveId(new PasswordAuthentication(username, password), identityProof);
	}

	@Override
	public void proveIdentity(String username, String password,
			IdentityProof identityProof) throws UserCreationFailedException {
		servers.get(0).proveId(new PasswordAuthentication(username, password), identityProof);

	}

	@Override
	public String authenticate(String username, String password, Policy policy) {
		List<String> assertion =new LinkedList<>();
		for(String attr:policy.getNeededAttributes())
			assertion.add(attr);
		return servers.get(0).authenticate(new PasswordAuthentication(username, password), assertion);
	}


}
