package eu.olympus.client;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import org.apache.milagro.amcl.HASH512;
import org.apache.milagro.amcl.RAND;
import org.apache.milagro.amcl.BLS461.BIG;
import org.apache.milagro.amcl.BLS461.ECP2;
import org.apache.milagro.amcl.BLS461.ROM;

import eu.olympus.client.interfaces.ClientCryptoModule;
import sun.security.rsa.RSAPublicKeyImpl;

/**
 * Software implementation of the ClientCryptoModule used by PESTO. 
 *
 */
public class SoftwareClientCryptoModule implements ClientCryptoModule{

	private final BigInteger modulus;
	private Random rand;
	private RAND rng = new RAND();
	
	/**
	 * Consructor for the crypto module.
	 * @param random A RNG
	 * @param modulus The modulus of the RSA prime used for the RSA
	 * (vIdP) signing algorithm
	 */
	public SoftwareClientCryptoModule(Random random, BigInteger modulus) {
		this.rand = random;
		rng.seed(0, null); //TODO
		this.modulus = modulus;
	}

	@Override
	public byte[] sign(PrivateKey privateKey, List<byte[]> message) throws Exception{
		Signature sig = Signature.getInstance("SHA256withECDSA");
		sig.initSign(privateKey);
		for(byte[] bytes : message) {
			sig.update(bytes);
		}
		return sig.sign();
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
	public PublicKey getStandardRSAkey() throws Exception{
		RSAPublicKeySpec spec = new RSAPublicKeySpec(modulus, new BigInteger("65537"));
		KeyFactory keyFactory = KeyFactory.getInstance("RSA");
		return keyFactory.generatePublic(spec);
		// return new RSAPublicKeyImpl(modulus, new BigInteger("65537"));
	}

	@Override
	public BigInteger getModulus() {
		return this.modulus;
	}
	
	@Override
	public KeyPair generateKeysFromBytes(byte[] bytes) throws Exception {
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
		SecureRandom secure = SecureRandom.getInstance("SHA1PRNG"); //Seems to be the only alg?
		ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1");
		secure.setSeed(bytes);
		keyGen.initialize(spec, secure);
		return keyGen.generateKeyPair();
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
	public ECP2 hashAndMultiply(BIG r, byte[] password) {
		BIG order = new BIG(ROM.CURVE_Order);
		r.mod(order);
		ECP2 xMark = hashToECP2(password).mul(r);
		return xMark;
	}
	
	private ECP2 hashToECP2(byte[] input) {
		HASH512 h = new HASH512();
		h.process_array(input);
		byte[] bytes = h.hash();
		BIG big1 = BIG.fromBytes(bytes);
		
		return ECP2.generator().mul(big1);
	}

}
