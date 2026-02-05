package eu.olympus.unit.server;

import static org.hamcrest.core.Is.is;
import static org.junit.Assert.assertThat;

import eu.olympus.server.SoftwareServerCryptoModule;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.LinkedList;
import java.util.Random;

import org.apache.commons.codec.binary.Base64;
import org.apache.milagro.amcl.BLS461.ECP2;
import org.junit.Before;
import org.junit.Test;

import eu.olympus.model.OPRFResponse;
import eu.olympus.model.RSASharedKey;
import eu.olympus.server.PestoIdP;
import eu.olympus.server.storage.InMemoryPestoDatabase;
import sun.security.rsa.RSAPrivateCrtKeyImpl;

public class TestPestoIdP {
	
	PestoIdP idp;
	InMemoryPestoDatabase db;
	KeyPair serverKey;
	SoftwareServerCryptoModule crypto;
	
	@Before
	public void setup() throws Exception {
		db = new InMemoryPestoDatabase();
		idp = new PestoIdP(db, 0);
		crypto = new SoftwareServerCryptoModule(new Random(0));
		
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		serverKey = keyGen.generateKeyPair();
		RSAPrivateCrtKeyImpl pk = (RSAPrivateCrtKeyImpl)serverKey.getPrivate();
		
		BigInteger d = pk.getPrivateExponent();//new BigInteger(pk.getModulus().bitLength(), new Random(1));
	//	BigInteger dPublic = pk.getPrivateExponent().subtract(d);
		
		BigInteger[] blindings = new BigInteger[1];
		blindings[0] = new BigInteger(1024, new Random(0));
		BigInteger[] secrets = new BigInteger[1];
		secrets[0] = new BigInteger(1024, new Random(1));
		
		idp.setup(new RSASharedKey(pk.getModulus(), d, pk.getPublicExponent()), blindings, secrets, new LinkedList<PestoIdP>());
	}
/*
	@Test
	public void testSetup() throws Exception {
		// Dummy test for code coverage 
		PasswordJWTIdP idp2 = new PasswordJWTIdP(db);
		idp2.setup(null, null);
	}*/
	
	@Test
	public void testSimpleCreation() throws Exception{
		String user = "User5";

		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		long salt = System.currentTimeMillis();
		byte[] nonce = crypto.constructNonce(user, salt);
		//TODO FIXME
		ECP2 x = ECP2.generator();
		idp.performOPRF(String.valueOf(salt), user, x);
		
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair.getPrivate());
		sig.update(nonce);
		sig.update(user.getBytes());
		byte[] signature = sig.sign();
		
		idp.finishRegistration(user, pair.getPublic(), signature, salt, null);
		
		assertThat(db.getUserKey(user), is(pair.getPublic()));
	}
	
	@Test
	public void testOPRF() throws Exception{
		String user = "User5";

		byte[] rawssid = new byte[32];
		new Random(1).nextBytes(rawssid);
		String ssid = Base64.encodeBase64String(rawssid);
		//TODO FIXME
		ECP2 x = ECP2.generator();
		OPRFResponse response = idp.performOPRF(ssid, user, x);
		
		assertThat(response.getSsid(), is(ssid));
	}

	/*
	@Test
	public void testVerificationNoKeyGeneration() throws Exception{
		PasswordJWTIdP idp2 = new PasswordJWTIdP(db);

		PasswordAuthentication userAndPassword = new PasswordAuthentication("User1", "test1234");
		idp2.createUser(userAndPassword);
		String token = idp2.authenticate(userAndPassword, new LinkedList<String>());
		
		assertThat(token, is("Failed : IdP not initialized"));
	}
	
/*	@Test
	public void testVerificationBadVerification() throws Exception{
		PasswordAuthentication userAndPassword = new PasswordAuthentication("User1", "test1234");
		idp.createUser(userAndPassword);
		
		PasswordAuthentication badCredential = new PasswordAuthentication("User1", "password");
		String token = idp.authenticate(badCredential, new LinkedList<String>());
		
		assertThat(token, is("Failed"));
	}

	@Test
	public void testCreateAndProve() throws Exception{
		String user = "User";
		PasswordAuthentication userAndPassword = new PasswordAuthentication(user, "test1234");
		
		Map<String, Object> attributes = new HashMap<String, Object>();
		attributes.put("name", "John");
		attributes.put("country", "dk");
		attributes.put("age", "10");
		attributes.put("height", "1.8");

		IdentityProof idProof = new IdentityProof("signature", attributes);

		idp.createUserAndProveId(userAndPassword, idProof);

		Map<String, Object> result = db.getAttributes(user);
		assertThat(result.size(), is(4));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}

	@Test
	public void testProveId() throws Exception {

		PasswordAuthentication userAndPassword = new PasswordAuthentication("UserX", "test1234");
		idp.createUser(userAndPassword);
		Map<String, Object> attributes = new HashMap<String, Object>();
		attributes.put("name", "John");
		attributes.put("country", "dk");
		
		IdentityProof idProof = new IdentityProof("signature", attributes);
		
		idp.proveId(userAndPassword, idProof);

		Map<String, Object> result = db.getAttributes("UserX");
		assertThat(result.size(), is(2));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}
	
	@Test(expected=UserCreationFailedException.class)
	public void testProveIdBadUser() throws Exception {
		Map<String, Object> attributes = new HashMap<String, Object>();
		attributes.put("name", "John");
		attributes.put("country", "dk");
		attributes.put("age", "10");
		attributes.put("height", "1.8");

		IdentityProof idProof = new IdentityProof("signature", attributes);
		
		idp.proveId(new PasswordAuthentication("UserX", "pw"), idProof);
		fail();
	}
	
	@Test
	public void testVerificationWithAssertions() throws Exception{
		PasswordAuthentication userAndPassword = new PasswordAuthentication("UserX", "test1234");
		Map<String, Object> attributes = new HashMap<String, Object>();
		attributes.put("name", "John");
		attributes.put("country", "dk");
		IdentityProof idProof = new IdentityProof("signature", attributes);
		idp.createUserAndProveId(userAndPassword, idProof);
		
		List<String> claims = new LinkedList<String>();
		claims.add("name");
		String token = idp.authenticate(userAndPassword, claims);
		
		assertThat(token, not("Failed"));
	}
*/
}
