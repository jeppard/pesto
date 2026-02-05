package eu.olympus.server.storage;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import eu.olympus.model.Attribute;
import eu.olympus.server.interfaces.PestoDatabase;

/**
 * In memory implementation of the PestoDatabase.
 * The implementation contains two hashmaps:
 * -A map of User and their UserData
 * -A map of the partial server signatures on user public keys (used for registration)
 *
 */
public class InMemoryPestoDatabase implements PestoDatabase{

	private final Map<String, UserData> users;
	private final Map<String, List<byte[]>> partialServerSignatures;
	
	public InMemoryPestoDatabase(){
		this.users = new HashMap<>();
		this.partialServerSignatures = new HashMap<>();
	}

	public static InMemoryPestoDatabase getInstance(){
		//TODO Change to singleton when servers are run in different instances (expected behaviour)
		/*if(instance == null){ //Double checked locking. Another possibility is to make the method synchronized but it would be less efficient.
			synchronized (InMemoryPestoDatabase.class) {
				if(instance == null){
					instance = new InMemoryPestoDatabase();
				}
			}
		}
		return instance;*/
		return new InMemoryPestoDatabase();
	}


	@Override
	public void addUser(String username, PublicKey key, long salt) {
		UserData user = new UserData(key, salt);
		this.users.put(username, user);
	}


	@Override
	public Map<String, Attribute> getAttributes(String username) {
		return this.users.get(username).getAttributes();
	}

	@Override
	public void addAttributes(String username, Map<String, Attribute> attributes) {
		this.users.get(username).getAttributes().putAll(attributes);
	}
	
	@Override
	public boolean hasUser(String username) {
		return this.users.containsKey(username);
	}

	@Override
	public PublicKey getUserKey(String username) {
		try {
			return this.users.get(username).getPublicKey();
		} catch (Exception e) {
			return null;
		}
	}

	@Override
	public void addPartialSignature(String username, byte[] signature) {
		if(!this.partialServerSignatures.containsKey(username)) {
			this.partialServerSignatures.put(username, new ArrayList<byte[]>());
		}
		this.partialServerSignatures.get(username).add(signature);
	}

	@Override
	public List<byte[]> getPartialSignatures(String username) {
		return this.partialServerSignatures.get(username);
	}

	@Override
	public void deletePartialSignatures(String username) {
		this.partialServerSignatures.remove(username);
	}

	@Override
	public long getLastSalt(String username) {
		return this.users.get(username).getSalt();
	}

	@Override
	public void setSalt(String username, long salt) {
		this.users.get(username).setSalt(salt);
	}

}
