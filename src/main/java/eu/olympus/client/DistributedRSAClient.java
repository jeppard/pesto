package eu.olympus.client;

import java.math.BigInteger;
import java.security.interfaces.RSAPublicKey;
import java.util.LinkedList;
import java.util.List;

import eu.olympus.client.interfaces.UserClient;
import eu.olympus.model.IdentityProof;
import eu.olympus.model.PasswordAuthentication;
import eu.olympus.model.Policy;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.DistributedRSAIdP;
import eu.olympus.util.JWTUtil;

public class DistributedRSAClient implements UserClient {

	private List<DistributedRSAIdP> servers;
	private BigInteger modulus;
	
	public DistributedRSAClient(List<DistributedRSAIdP> servers) {
		this.servers = servers;
		RSAPublicKey pk = (RSAPublicKey)servers.get(0).getPublicKey();
		modulus = pk.getModulus();
	}

	@Override
	public void createUser(String username, String password) throws UserCreationFailedException {
		for (DistributedRSAIdP server: servers){
			server.createUser(new PasswordAuthentication(username, password));
		}
	}

	@Override
	public void createUserAndProveIdentity(String username, String password, IdentityProof identityProof) throws UserCreationFailedException {
		for (DistributedRSAIdP server: servers){
			server.createUserAndProveId(new PasswordAuthentication(username, password), identityProof);
		}
	}

	@Override
	public void proveIdentity(String username, String password,
			IdentityProof identityProof) throws UserCreationFailedException {
		for (DistributedRSAIdP server: servers){
			server.proveId(new PasswordAuthentication(username, password), identityProof);
		}

	}

	@Override
	public String authenticate(String username, String password, Policy policy) {
		List<String> assertion =new LinkedList<>();
		for(String attr:policy.getNeededAttributes())
			assertion.add(attr);
		List<String> partialTokens = new LinkedList<String>();
		for (DistributedRSAIdP server: servers){
			String partialToken = server.authenticate(new PasswordAuthentication(username, password), assertion);
			partialTokens.add(partialToken);
		}
		String combinedToken = JWTUtil.combineTokens(partialTokens, modulus);
		return combinedToken;
	}
}
