package eu.olympus.verifier;

import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.SignatureVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import eu.olympus.verifier.interfaces.Verifier;

/**
 * Simple class for verifying if a JSON Web Token
 * is signed by a specific RSA public key.
 *
 */
public class JWTVerifier implements Verifier {

	Algorithm algorithm;
	
	/**
	 * Instantiate the verifier
	 * @param pk The public key to use for verification
	 */
	public JWTVerifier(PublicKey pk){
		this.algorithm = Algorithm.RSA256((RSAPublicKey)pk);
	}
	

	@Override
	public boolean verify(String token) {
	com.auth0.jwt.JWTVerifier verifier = JWT.require(algorithm)
	            .build(); 
		try{
			DecodedJWT jwt = verifier.verify(token);
			// Claims may be printed for debugging:
			//for(String s: jwt.getClaims().keySet()){
			//}
		}catch(SignatureVerificationException e) {
			return false;
		}
		return true;
	}

}
