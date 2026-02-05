package eu.olympus.server;


import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Map;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTCreator.Builder;
import com.auth0.jwt.algorithms.Algorithm;
import eu.olympus.model.Attribute;
import eu.olympus.server.interfaces.TokenGenerator;

public class JWTTokenGenerator implements TokenGenerator {

	Algorithm algorithm;
	RSAPrivateKey privateKey;
	RSAPublicKey publicKey;
	
	public JWTTokenGenerator() {
		this.algorithm = null;
	}

	@Override
	public String generateToken(Map<String, Attribute> assertions) throws Exception {
		if(algorithm == null) {
			//Automatically run key generation?
			throw new Exception();
		}
		Builder b = JWT.create();
		for(String attribute : assertions.keySet()) {
			Object value = assertions.get(attribute).getAttr();
			if(value instanceof String) {
				b.withClaim(attribute, (String)value);	
			} else if(value instanceof Integer) {
				b.withClaim(attribute, (Integer)value);
			} else if(value instanceof Double) {
				b.withClaim(attribute, (Double)value);
			} else {
				throw new Exception("Assertion type not supported");
			}
			
		}
		return b.sign(algorithm);
	}

	
	/**
	 * Handle persistence of keys
	 */
	public void generateKey() throws Exception{
		//TODO also store key in keystorage for persistance
		//TODO do a look up in keystorage for persistance
		
		KeyPairGenerator keyGen;
		
		keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		this.privateKey = (RSAPrivateKey)pair.getPrivate();
		this.publicKey = (RSAPublicKey)pair.getPublic();
	
		this.algorithm = Algorithm.RSA256(this.publicKey, this.privateKey);
	}


	@Override
	public PublicKey getPublicKey() {
		return this.publicKey;
	}

}
