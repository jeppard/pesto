package eu.olympus.server;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import org.apache.milagro.amcl.HASH512;
import org.apache.milagro.amcl.RAND;
import org.apache.milagro.amcl.BLS461.BIG;
import org.apache.milagro.amcl.BLS461.ECP;
import org.apache.milagro.amcl.BLS461.ECP2;
import org.apache.milagro.amcl.BLS461.FP12;
import org.apache.milagro.amcl.BLS461.PAIR;

import eu.olympus.model.RSASharedKey;
import eu.olympus.server.interfaces.ServerCryptoModule;
import eu.olympus.util.KeySerializer;
import eu.olympus.util.SignatureUtil;
import sun.security.rsa.RSAPublicKeyImpl;

public class SoftwareServerCryptoModule implements ServerCryptoModule {

	private BigInteger modulus;
	private BigInteger privateKey;
	private BigInteger[] blindingKeys;
	private BigInteger[] secrets;
	private final FP12 generator = org.apache.milagro.amcl.BLS461.PAIR.fexp(PAIR.ate(ECP2.generator(),ECP.generator()));
	private BIG keyAsBIG;
	private Random rand;
	private RAND rng = new RAND();
	
	
	public SoftwareServerCryptoModule(Random random) {
		this.rand = random;
		rng.seed(0, null); //TODO
	}

	public void setupServer(RSASharedKey keyMaterial, BigInteger[] blindings, BigInteger[] secrets) {
		this.modulus = keyMaterial.getModulus();
		this.privateKey = keyMaterial.getPrivateKey();
		this.keyAsBIG = BIG.fromBytes(privateKey.toByteArray());
		this.blindingKeys = blindings;
		this.secrets = secrets;
	}
	
	@Override
	public byte[] sign(PublicKey publicKey, byte[] input, int myId) throws Exception {
		byte[] serverSignature = SignatureUtil.sign(KeySerializer.serialize(publicKey).getBytes(), modulus, privateKey, blindingKeys, myId, input, secrets);
		return serverSignature;
	}

	@Override
	public boolean verifySignature(PublicKey publicKey, List<byte[]> input, byte[] signature) throws Exception {
		Signature sig = null;
		if("RSA".equals(publicKey.getAlgorithm())) {
			sig = Signature.getInstance("SHA256withRSA");
		} else {
			sig = Signature.getInstance("SHA256withECDSA");
		}
		sig.initVerify(publicKey);
		for(byte[] bytes: input) {
			sig.update(bytes);
		}
		return sig.verify(signature);
	}

	@Override
	public byte[] getBytes(int noOfBytes) {
		byte[] bytes = new byte[noOfBytes];
		rand.nextBytes(bytes);
		return bytes;
	}
	
	@Override
	public ECP hashToGroup1Element(byte[] input) {
		HASH512 h = new HASH512();
		h.process_array(input);
		byte[] bytes = h.hash();
		BIG big1 = BIG.fromBytes(bytes);
		return ECP.generator().mul(big1);
	}

	
	private BIG hashToBIG(byte[] input, String ssid) {
		HASH512 h = new HASH512();
		h.process_array(input);
		h.process_array(ssid.getBytes());
		byte[] bytes = h.hash();

		return BIG.fromBytes(bytes);
	}

	@Override
	public byte[] combineSignatures(List<byte[]> partialSignatures, byte[] message) throws Exception {
		byte[] combinedSignature = SignatureUtil
				.combineSignatures(partialSignatures, modulus, message);
		return combinedSignature;
	}
	
	@Override
	public PublicKey getStandardRSAkey() throws Exception{
		RSAPublicKeySpec spec = new RSAPublicKeySpec(modulus, new BigInteger("65537"));
		KeyFactory keyFactory = KeyFactory.getInstance("RSA");
		return keyFactory.generatePublic(spec);
		// return new RSAPublicKeyImpl(modulus, new BigInteger("65537"));
	}

	@Override
	public byte[] hash(List<byte[]> input) {
		HASH512 h = new HASH512();
		for(byte[] b: input) {
			h.process_array(b);
		}
		return h.hash();
	}

	@Override
	public byte[] constructNonce(String username, long salt) {
		ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES);
		buffer.putLong(salt);
		List<byte[]> toHash = new ArrayList<>();
		toHash.add(buffer.array());
		toHash.add(username.getBytes());
		return hash(toHash);
	}

	@Override
	public BIG getRandomNumber() {
		return BIG.random(rng);
	}

	@Override
	public BigInteger getModulus() {
		return this.modulus;
	}

	@Override
	public FP12 hashAndPair(byte[] input, ECP2 x) {
		ECP t = hashToGroup1Element(input).mul(keyAsBIG);
		FP12 y = PAIR.fexp(PAIR.ate(x, t));
		return y;
	}

	@Override
	public FP12 generateBlinding(String ssid, int myId) {
		FP12 product = new FP12();
		product.one();
		for(int i = 0; i< blindingKeys.length; i++) {
			if(i != (myId)) { //skip s_(i,i)
				BIG value = hashToBIG(blindingKeys[i].toByteArray(), ssid);
				FP12 val = generator.pow(value);
				if(i< myId) {
					val.inverse();						
				}
				product.mul(val);
			}
		}
		return product;

	}
}
