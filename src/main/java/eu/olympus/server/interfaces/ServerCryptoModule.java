package eu.olympus.server.interfaces;

import eu.olympus.util.CommonCrypto;
import java.math.BigInteger;
import java.security.PublicKey;
import java.util.List;

import org.apache.milagro.amcl.BLS461.ECP;
import org.apache.milagro.amcl.BLS461.ECP2;
import org.apache.milagro.amcl.BLS461.FP12;

import eu.olympus.model.RSASharedKey;

//TODO add support for PABC
/**
 * Interface for the crypto module used by the (PESTO) partial IdP.
 * 
 * The implementations may be purely software based or use
 * various hardware augmentations, e.g. Hardware Security Modules,
 * Secure Enclaves, etc. 
 *
 */
public interface ServerCryptoModule extends CommonCrypto {

	/**
	 * Perform a signature on the provided public key, using the provided nonce.
	 * @param publicKey The key to sign.
	 * @param nonce The nonce to use as salt
	 * @return signature 
	 * @throws Exception If something went wrong.
	 */
	public byte[] sign(PublicKey publicKey, byte[] nonce, int myId) throws Exception;

	/**
	 * Configure the crypto module
	 * @param keyMaterial The RSA key to use
	 * @param blindings The PESTO blinding to use
	 * @param secrets The PESTO secrets to use for resharing the key material
	 */
	public void setupServer(RSASharedKey keyMaterial, BigInteger[] blindings, BigInteger[] secrets);

	/**
	 * Hash a byte array to a point on the BLS461 curve (Group 1) 
	 * @param input The bytes to hash
	 * @return Element of Group 1 on the BLS461 curve.
	 */
	public ECP hashToGroup1Element(byte[] input);

	public byte[] combineSignatures(List<byte[]> partialSignatures, byte[] message) throws Exception;

	public FP12 hashAndPair(byte[] bytes, ECP2 x);

	public FP12 generateBlinding(String ssid, int myId);

}
