package eu.olympus.server;


import java.math.BigInteger;
import java.nio.charset.Charset;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;

import eu.olympus.model.Attribute;
import org.apache.commons.codec.binary.Base64;
import java.util.Map;
import org.json.simple.JSONObject;

import eu.olympus.server.interfaces.TokenGenerator;

public class ThresholdRSAJWTTokenGenerator implements TokenGenerator {

	private PublicKey publicKey;
	private BigInteger modulus;
	private BigInteger di;

	public static byte JWT_PART_SEPARATOR = (byte)46;
	private static final byte[] SHA256    = new byte[]{(byte)0x30, (byte)0x31,
			(byte)0x30, (byte)0x0d, (byte)0x06, (byte)0x09, (byte)0x60,
			(byte)0x86, (byte)0x48,	(byte)0x01, (byte)0x65, (byte)0x03,
			(byte)0x04, (byte)0x02, (byte)0x01, (byte)0x05, (byte)0x00,
			(byte)0x04, (byte)0x20};
	
	
	public ThresholdRSAJWTTokenGenerator() {
	}

	@Override
	public String generateToken(Map<String, Attribute> assertions) throws Exception {

		String header = buildJWTHeader();
		byte[] headerBytes = header.getBytes(Charset.defaultCharset());//Should be UTF-8
		String payload = buildJWTPayload(assertions);
		byte[] payloadBytes = payload.getBytes(Charset.defaultCharset());
		byte[] toBeSigned = new byte[headerBytes.length+payloadBytes.length+1];
		System.arraycopy(headerBytes, 0, toBeSigned, 0, headerBytes.length);
		toBeSigned[headerBytes.length] = JWT_PART_SEPARATOR;
		System.arraycopy(payloadBytes, 0, toBeSigned, headerBytes.length+1, payloadBytes.length);

		int emLen = modulus.bitLength()/8;
				
		if((modulus.bitLength()%8) != 0) {
			emLen++;
		}
		
		byte[] em = emsaEncode(toBeSigned, emLen); //Step 1 
		BigInteger m = new BigInteger(em); //Step 2
		if(m.compareTo(modulus) >0 ) {  // Is this check even needed?
			throw new Exception("Message is too large!");
		}
		BigInteger s = m.modPow(di, modulus); //Step 3
		
		byte[] signature = s.toByteArray();// Step 4
		
		if(signature.length > emLen) {
			byte[] newSig = new byte[signature.length-1];
			System.arraycopy(signature, 1, newSig, 0, signature.length-1);
			signature = newSig;
		}
		String jwtToken = header.concat(".").concat(payload).concat(".").concat(Base64.encodeBase64URLSafeString(signature));
		
		return jwtToken;
	}

	private byte[] emsaEncode(byte[] message, int emLen) throws Exception {
		MessageDigest sha = MessageDigest.getInstance("SHA-256");
		sha.update(message);
		byte[] hash = sha.digest();
		byte[] dInfo = new byte[hash.length+SHA256.length];
		System.arraycopy(SHA256, 0, dInfo, 0, SHA256.length);
		System.arraycopy(hash, 0, dInfo, SHA256.length, hash.length);
		
		int tLen = dInfo.length;
		byte[] ps = new byte[emLen-tLen-3];
		for(int i = 0; i< ps.length; i++) {
			ps[i] = (byte)0xff;
		}
		byte[] em = new byte[emLen];
		em[0] = (byte)0x00;
		em[1] = (byte)0x01;
		System.arraycopy(ps, 0, em, 2, ps.length);
		em[ps.length+2] = (byte)0x00;
		System.arraycopy(dInfo, 0, em, ps.length+3, tLen);
		return em;
	}

	private String buildJWTPayload(Map<String, Attribute> assertions) throws Exception{
		JSONObject json = new JSONObject();
		for(String key:assertions.keySet())
			json.put(key,assertions.get(key).toString()); //TODO Don't know why this is needed (before it was an Object and could be passed directly). Using directly Attribute results in: '{"Name":John Doe}' doesn't have a valid JSON format
		return Base64.encodeBase64URLSafeString(json.toJSONString().getBytes());
	}
	
	private String buildJWTHeader() {
		JSONObject json = new JSONObject();
		json.put("alg", "RS256");
		return Base64.encodeBase64URLSafeString(json.toJSONString().getBytes());
	}

	public void setupKey(BigInteger di, BigInteger modulus, BigInteger exponent) throws Exception {
		this.modulus = modulus;
		this.di = di;
		
		KeyFactory kf = KeyFactory.getInstance("RSA");
		RSAPublicKeySpec pubSpec = new RSAPublicKeySpec(modulus, exponent);
		this.publicKey = kf.generatePublic(pubSpec);
	}
	
	@Override
	public PublicKey getPublicKey() {
		return this.publicKey;
	}

}
