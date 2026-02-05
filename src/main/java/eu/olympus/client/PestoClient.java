package eu.olympus.client;

import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import eu.olympus.model.Policy;
import org.apache.milagro.amcl.BLS461.BIG;
import org.apache.milagro.amcl.BLS461.CONFIG_BIG;
import org.apache.milagro.amcl.BLS461.ECP2;
import org.apache.milagro.amcl.BLS461.FP12;
import org.apache.milagro.amcl.BLS461.ROM;

import eu.olympus.client.interfaces.ClientCryptoModule;
import eu.olympus.client.interfaces.UserClient;
import eu.olympus.model.IdentityProof;
import eu.olympus.model.OPRFResponse;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PestoIdP;
import eu.olympus.util.JWTUtil;
import eu.olympus.util.KeySerializer;


public class PestoClient implements UserClient {

	private List<? extends PestoIdP> servers;
	private ExecutorService executorService;

	private ClientCryptoModule cryptoModule;
	
	public PestoClient(List<? extends PestoIdP> servers) throws NoSuchAlgorithmException {
		this.servers = servers;
		RSAPublicKey pk = (RSAPublicKey)servers.get(0).getPublicKey();
		
		cryptoModule = new SoftwareClientCryptoModule(new Random(1), pk.getModulus());
		this.executorService= Executors.newFixedThreadPool(servers.size());
	}

	@Override
	public void createUser(String username, String password) throws UserCreationFailedException {
		createUserAndProveIdentity(username, password, null);
	}

	@Override
	public void createUserAndProveIdentity(String username, String password, IdentityProof identityProof) throws UserCreationFailedException {
		try{
			byte[] pw = password.getBytes(); //TODO add charset
			long salt = System.currentTimeMillis();
			KeyPair ukp = performOPRF(username, pw, String.valueOf(salt));
			byte[] nonce = this.cryptoModule.constructNonce(username, salt);
			byte[] signature = signUidAndNonce(ukp.getPrivate(), username.getBytes(), nonce);
			int approvedCount = 0;
			List<Future<byte[]>> futures = new ArrayList<Future<byte[]>>();
			for (PestoIdP server: servers){
				futures.add(executorService.submit(() -> server.finishRegistration(username, ukp.getPublic(), signature, salt, identityProof)));
			}
			byte[][] signatures = new byte[servers.size()][];
			int it = 0;
			for(Future<byte[]> bytes : futures) {
				signatures[it] = bytes.get();
				it++;
			}
			for (int i = 0; i< servers.size(); i++){	
				//Verify combined signature
				PublicKey combKey = cryptoModule.getStandardRSAkey();
				List<byte[]> input = new ArrayList<byte[]>();
				input.add(KeySerializer.serialize(ukp.getPublic()).getBytes());
				if(cryptoModule.verifySignature(combKey, input, signatures[i])) {
					approvedCount++;
				}
			}
			if(approvedCount != servers.size()) {
				throw new UserCreationFailedException("Not all servers finished registration");
			}
		} catch(Exception e) {
			e.printStackTrace();
			throw new UserCreationFailedException(e);
		}
	}

	@Override
	public void proveIdentity(String username, String password,
			IdentityProof identityProof) throws UserCreationFailedException {
		byte[] pw = password.getBytes();
		long salt = System.currentTimeMillis();
		byte[] nonce = this.cryptoModule.constructNonce(username, salt);
		
		try{
			KeyPair ukp = performOPRF(username, pw, Arrays.toString(nonce));
			byte[] signature = signUidAndNonce(ukp.getPrivate(), username.getBytes(), nonce);
			for (PestoIdP server: servers){
				server.proveIdentity(username, salt, signature, identityProof);
				//TODO handle response?
				//TODO We need to wait for the futures to finish, should be integrated with response
			}

		} catch(Exception e) {
			e.printStackTrace();
			throw new UserCreationFailedException(e);
		}
	}

	@Override
	public String authenticate(String username, String password, Policy policy) {
		
		byte[] pw = password.getBytes();
		long salt = System.currentTimeMillis();
		byte[] nonce = this.cryptoModule.constructNonce(username, salt);

		try{
			KeyPair ukp = performOPRF(username, pw, Arrays.toString(nonce));
			byte[] signature = signUidAndNonce(ukp.getPrivate(), username.getBytes(), nonce); //TODO Add the "policy" to this (also on IdP part)
			List<String> partialTokens = new LinkedList<String>();
			List<Future<String>> authentications = new ArrayList<Future<String>>();
			List<String> assertion =new LinkedList<>();
			for(String attr:policy.getNeededAttributes())
				assertion.add(attr);
			for (PestoIdP server: servers){
				authentications.add(executorService.submit(() -> server.authenticate(username, salt, signature, assertion)));
			}
			for(Future<String> resp : authentications) {
				partialTokens.add(resp.get());
			}
			return JWTUtil.combineTokens(partialTokens, cryptoModule.getModulus());
		} catch(Exception e) {
			e.printStackTrace();
		}
		return null;
	}

	private KeyPair performOPRF(String username, byte[] pw, String ssid) throws Exception {
		BIG r = cryptoModule.getRandomNumber();
		ECP2 xMark = cryptoModule.hashAndMultiply(r, pw);

		List<Future<OPRFResponse>> futures = new ArrayList<Future<OPRFResponse>>();
		for (PestoIdP server : servers) {
			futures.add(executorService.submit(() -> server.performOPRF(ssid, username, xMark)));
		}
		List<FP12> responses = new ArrayList<>();
		for (Future<OPRFResponse> resp : futures) {
			if (!ssid.equals(resp.get().getSsid())) {
				throw new UserCreationFailedException("Invalid server response");
			}
			responses.add(resp.get().getY());
		}

		byte[] privateBytes = processReplies(responses, r, username.getBytes(), pw);
		KeyPair keys = cryptoModule.generateKeysFromBytes(privateBytes);
		return keys;
	}

	private byte[] processReplies(List<FP12> responses, BIG r, byte[] username, byte[] password) {
		List<byte[]> toHash = new ArrayList<byte[]>();
		toHash.add(password);
		toHash.add(username);
		
		BIG rModInv = new BIG();
		rModInv.copy(r);
		rModInv.invmodp(new BIG(ROM.CURVE_Order));
		FP12 yMark = new FP12();
		yMark.one();
		for (FP12 current : responses) {
			FP12 receivedY = current.pow(rModInv);
			yMark.mul(receivedY);
		}
		byte[] rawBytes = new byte[12*CONFIG_BIG.MODBYTES];
		yMark.toBytes(rawBytes);
		toHash.add(rawBytes);
		
		return cryptoModule.hash(toHash);
	}
	
	private byte[] signUidAndNonce(PrivateKey privateKey, byte[] uid, byte[] nonce) throws Exception{
		List<byte[]> message = new ArrayList<byte[]>();
		message.add(nonce);
		message.add(uid);
		return cryptoModule.sign(privateKey, message);
	}
}

