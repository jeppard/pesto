package eu.olympus.server;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;

import org.apache.milagro.amcl.BLS461.ECP2;
import org.apache.milagro.amcl.BLS461.FP12;
import eu.olympus.model.IdentityProof;
import eu.olympus.model.OPRFResponse;
import eu.olympus.model.exceptions.ExistingUserException;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.interfaces.AuthenticationHandler;
import eu.olympus.server.interfaces.IdentityProver;
import eu.olympus.server.interfaces.PestoDatabase;
import eu.olympus.server.interfaces.ServerCryptoModule;
import eu.olympus.server.interfaces.Storage;
import eu.olympus.util.KeySerializer;

public class PestoAuthenticationHandler extends AuthenticationHandler{

	private PestoDatabase database;
	private List<PestoIdP> servers;
	private ServerCryptoModule crypto;
	private int id;
	/** The amount of time, in miliseconds, we allow the user's salt to be off by compared to the
	 *	current time. This is required to avoid someone doing a denial of service attack of a user by
	 *	hammering the DB with time stamps far in the future.
	 */
	private static final long allowedTimeDiff = 10000;
	
	
	public PestoAuthenticationHandler(Storage database, int id, ServerCryptoModule crypto) throws Exception {
		super(database);
		if(database instanceof PestoDatabase) {
			this.database = (PestoDatabase) database;
		} else {
			throw new Exception("Not a valid database");
		}
		this.id = id;
		this.crypto = crypto;
		super.addIdentityProver(new IdentityProver(){
			//TODO remove test prover
			@Override
			public boolean isValid(IdentityProof proof) {
				return true;
			}
			
		});
	}
	
	public void setup(List<PestoIdP> serverSetup) {
		this.servers = serverSetup;
	}
	
	public OPRFResponse performOPRF(String ssid, String username, ECP2 x) {
		FP12 y = crypto.hashAndPair(username.getBytes(), x);
		FP12 product = crypto.generateBlinding(ssid, id);
		y.mul(product);
		OPRFResponse res = new OPRFResponse(y, ssid);
		return res;
	}
	
	//TODO A server (or anyone) may add multiple partial signatures, is this problematic?
	public void addPartialServerSignature(String ssid, byte[] signature) {
		this.database.addPartialSignature(ssid, signature);
	}
	
	public byte[] finishRegistration(String username, PublicKey publicKey, byte[] signature, long salt, IdentityProof idProof) throws Exception {
		if(this.database.hasUser(username)) {
			throw new ExistingUserException();
		}
		long currentTime = System.currentTimeMillis();
		if (salt > currentTime+allowedTimeDiff || salt < currentTime - allowedTimeDiff) {
			throw new UserCreationFailedException("Timestamp in request is either too new or too old");
		}

		byte[] nonce = crypto.constructNonce(username, salt);
		List<byte[]> list = new ArrayList<byte[]>();
		list.add(nonce);
		list.add(username.getBytes());
		if(!crypto.verifySignature(publicKey, list, signature)) {
			throw new UserCreationFailedException("Invalid signature");
		}
		
		byte[] serverSignature = crypto.sign(publicKey, nonce, id);

		addPartialServerSignature(username, serverSignature);
		for(PestoIdP idp: servers) {
			idp.addPartialServerSignature(username, serverSignature);
		}

		while(this.database.getPartialSignatures(username).size() < servers.size()+1) {
			// Keep querying the database to check when all partial signatures are in
			Thread.sleep(2);
		}

		byte[] message = KeySerializer.serialize(publicKey).getBytes();

		//	Verify combined signature
		byte[] combinedSignature = crypto.combineSignatures(this.database.getPartialSignatures(username), message);

		List<byte[]> input = new ArrayList<byte[]>();
		input.add(KeySerializer.serialize(publicKey).getBytes());
		boolean valid = crypto.verifySignature(crypto.getStandardRSAkey(), input, combinedSignature);
		this.database.deletePartialSignatures(username); // TODO this should be done in case of any failure during the process

		if(!valid) {
			throw new UserCreationFailedException("Invalid server signature on received public key from user "+username);
		}
		this.database.addUser(username, publicKey, salt);
		if(idProof != null) {
			// TODO handle verification of identity information
			addAttributes(username, idProof);
		}
		return combinedSignature;
	}

	/**
	 * 
	 * @param username
	 * @param salt
	 * @param signature
	 * @return
	 * @throws Exception
	 */
	public boolean authenticate(String username, long salt, byte[] signature) throws Exception {
		PublicKey userKey = this.database.getUserKey(username);
		if (userKey == null) {
			return false;
		}
		if (!checkSalt(username, salt)) {
			return false;
		}
		byte[] nonce = crypto.constructNonce(username, salt);
		List<byte[]> list = new ArrayList<>(1);
		list.add(nonce);
		list.add(username.getBytes());
		boolean valid = crypto.verifySignature(userKey, list, signature);
		database.setSalt(username, salt);
		return (valid );
	}

	/**
	 * Verify that the salt is valid.
	 * @param username
	 * @param salt
	 * @return true if the request is valid. False otherwise.
	 */
	private boolean checkSalt(String username, long salt) {
		long oldSalt = this.database.getLastSalt(username);
		if (salt < oldSalt) {
			// Someone is reusing salt
			return false;
		}
		long currentTime = System.currentTimeMillis();
		if (salt > currentTime+allowedTimeDiff || salt < currentTime - allowedTimeDiff) {
			// The salt is too far from the current time
			return false;
		}
		return true;
	}

}
