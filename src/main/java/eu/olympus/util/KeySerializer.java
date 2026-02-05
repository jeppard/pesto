package eu.olympus.util;

import java.security.InvalidKeyException;
import java.security.PublicKey;
import java.util.Base64;

import com.google.protobuf.InvalidProtocolBufferException;
import eu.olympus.model.SerializedKey;
import sun.security.ec.ECPublicKeyImpl;
import sun.security.rsa.RSAPublicKeyImpl;

public class KeySerializer {

	private KeySerializer(){
	}
	
	public static SerializedKey serialize(PublicKey key){
		return new SerializedKey(key.getAlgorithm(), key.getFormat(), Base64.getEncoder().encodeToString(key.getEncoded()));
	}
	
	public static PublicKey deSerialize(SerializedKey key) throws InvalidKeyException {
		if("RSA".equals(key.getAlgorithm())) {
			return new RSAPublicKeyImpl(Base64.getDecoder().decode(key.getEncoded()));
		}
		if("EC".equals(key.getAlgorithm())){
			return new ECPublicKeyImpl(Base64.getDecoder().decode(key.getEncoded()));
		}
		throw new InvalidKeyException(key.getAlgorithm()+" is not a supported algorithm type");
	}
	
}
