package eu.olympus.unit.server;

import static org.hamcrest.core.Is.is;
import static org.junit.Assert.assertThat;
import static org.junit.Assert.fail;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.security.*;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Random;

import eu.olympus.model.Attribute;
import org.apache.commons.codec.binary.Base64;
import org.apache.milagro.amcl.BLS461.BIG;
import org.apache.milagro.amcl.BLS461.ECP2;
import org.junit.Before;
import org.junit.Test;

import eu.olympus.model.IdentityProof;
import eu.olympus.model.RSASharedKey;
import eu.olympus.model.exceptions.ExistingUserException;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PestoAuthenticationHandler;
import eu.olympus.server.PestoIdP;
import eu.olympus.server.SoftwareServerCryptoModule;
import eu.olympus.server.interfaces.ServerCryptoModule;
import eu.olympus.server.interfaces.Storage;
import eu.olympus.server.storage.InMemoryPestoDatabase;
import sun.security.rsa.RSAPrivateCrtKeyImpl;


public class TestPestoAuthenticationHandler {
	
	PestoAuthenticationHandler pestoHandler;
	InMemoryPestoDatabase db;
	KeyPair userKeys;
	BigInteger modulus;
	long salt;
	SoftwareServerCryptoModule crypto;

	@Before
	public void setup() throws Exception{
		db = new InMemoryPestoDatabase();
		crypto = new SoftwareServerCryptoModule(new Random(0));
		
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		RSAPrivateCrtKeyImpl pk = (RSAPrivateCrtKeyImpl)pair.getPrivate();
		
		BigInteger d = pk.getPrivateExponent();
		BigInteger[] blindings = new BigInteger[1];
		blindings[0] = new BigInteger(1024, new Random(0));
		BigInteger[] secrets = new BigInteger[1];
		secrets[0] = new BigInteger(1024, new Random(1));
				
		modulus = pk.getModulus();
		
		
		ServerCryptoModule cm = new SoftwareServerCryptoModule(new Random(0));
		RSASharedKey sharedKey = new RSASharedKey(modulus, d, pk.getPublicExponent());
		cm.setupServer(sharedKey, blindings, secrets);
		pestoHandler = new PestoAuthenticationHandler(db, 0, cm);
		pestoHandler.setup(new LinkedList<PestoIdP>());
		
		userKeys = keyGen.generateKeyPair();
		salt = System.currentTimeMillis();
		db.addUser("user1", userKeys.getPublic(), salt);
	}

	@Test(expected=Exception.class)
	public void testBadConstructor() throws Exception {
		new PestoAuthenticationHandler(new Storage(){

			@Override
			public boolean hasUser(String username) {
				// TODO Auto-generated method stub
				return false;
			}

			@Override
			public Map<String, Attribute> getAttributes(String username) {
				// TODO Auto-generated method stub
				return null;
			}
			
			@Override
			public void addAttributes(String username, Map<String, Attribute> attributes) {
				// TODO Auto-generated method stub
			}}, 0, new SoftwareServerCryptoModule(new Random(0)));
		fail();
	}
	
	@Test
	public void testSimpleCreation() throws Exception{
		String user = "User5";

		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		byte[] rawssid = new byte[32];
		new Random(1).nextBytes(rawssid);
		long salt = System.currentTimeMillis();
		byte[] nonce = crypto.constructNonce(user, salt);
		//TODO FIXME

		ECP2 x = ECP2.generator();
		BIG r = new BIG(23323);
		x.mul(r);
		pestoHandler.performOPRF(String.valueOf(salt), user, x);
		
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair.getPrivate());
		sig.update(nonce);
		sig.update(user.getBytes());
		byte[] signature = sig.sign();
		
		pestoHandler.finishRegistration(user, pair.getPublic(), signature, salt, null);
		
		assertThat(db.getUserKey(user), is(PublicKey.class));
	}

	@Test
	public void testSimpleCreationWithIDProof() throws Exception{
		String user = "User5";

		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		long salt = System.currentTimeMillis();
		byte[] nonce = crypto.constructNonce(user, salt);
		
		ECP2 x = ECP2.generator();
		pestoHandler.performOPRF(String.valueOf(salt), user, x);
		
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair.getPrivate());
		sig.update(nonce);
		sig.update(user.getBytes());
		byte[] signature = sig.sign();
		
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		
		IdentityProof idProof = new IdentityProof("signature", attributes);
		pestoHandler.finishRegistration(user, pair.getPublic(), signature, salt, idProof);
		
		assertThat(db.getUserKey(user), is(PublicKey.class));
		Map<String, Attribute> result = db.getAttributes(user);
		assertThat(result.size(), is(2));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}

	}
/*	
	@Test
	public void testOPRF() throws Exception {
		String user = "User5";
		
		byte[] rawssid = new byte[32];
		new Random(1).nextBytes(rawssid);
		byte[] pw = "password".getBytes();
		String ssid = Base64.encodeBase64String(rawssid);
		
		BigInteger r = new BigInteger(modulus.bitLength(), new Random(0)).mod(modulus);
		BigInteger rInverse = r.modInverse(p.getZr().getOrder());
		Group2Element xMark = null;// hashToFieldElement(pw, p.getG2()).pow(r);

		OPRFResponse response1 = pestoHandler.performOPRF(ssid, user, xMark);
		Element yInversed = response1.getY().duplicate().pow(rInverse);
		byte[] firstBytes = yInversed.toBytes();		
		assertThat(response1.getSsid(), is(ssid));
		
		r = new BigInteger(modulus.bitLength(), new Random(0)).mod(modulus);
		rInverse = r.modInverse(p.getZr().getOrder());
		xMark = null;//hashToFieldElement(pw, p.getG2()).pow(r);
		new Random(2).nextBytes(rawssid);
		ssid = Base64.encodeBase64String(rawssid);
		
		OPRFResponse response2 = pestoHandler.performOPRF(ssid, user, xMark);
		yInversed = response2.getY().duplicate().pow(rInverse);
		byte[] secondBytes = yInversed.toBytes();		
		
		assertThat(firstBytes, is(secondBytes));
		assertThat(response2.getSsid(), is(ssid));

	}
	
	//TODO We need a multi server test of OPRF,
	// finishRegistration and failing server signatures
	
	
	@Test
	public void testOPRFMultiServer() throws Exception {
		String user = "User5";
		byte[] rawssid = new byte[32];
		new Random(1).nextBytes(rawssid);
		byte[] pw = "password".getBytes();
		String ssid = Base64.encodeBase64String(rawssid);
		
		PestoDatabase db2 = new InMemoryPestoDatabase();
		PestoAuthenticationHandler handler1 = new PestoAuthenticationHandler(db, 0, new SoftwareCryptoModule(0, new Random(0)));
		PestoAuthenticationHandler handler2 = new PestoAuthenticationHandler(db2, 1, new SoftwareCryptoModule(1, new Random(0)));
		
		BigInteger d1 = BigInteger.probablePrime(1024, new Random(0));
		BigInteger d2 = BigInteger.probablePrime(1024, new Random(1));

		BigInteger[] blindings1 = new BigInteger[2];
		blindings1[0] = new BigInteger(1024, new Random(0));
		blindings1[1] = new BigInteger(1024, new Random(2));
		BigInteger[] blindings2 = new BigInteger[2];		
		blindings2[0] = blindings1[1];
		blindings2[1] = blindings1[0];

		
		BigInteger[] secrets1 = new BigInteger[2];
		secrets1[0] = new BigInteger(1024, new Random(3));
		secrets1[1] = new BigInteger(1024, new Random(4));
		BigInteger[] secrets2 = new BigInteger[2];		
		secrets2[0] = secrets1[1];
		secrets2[1] = secrets1[0];
		
		
		handler1.setup(new LinkedList<PestoIdP>());
		handler2.setup(new LinkedList<PestoIdP>());

		db.addUser(user, userKeys.getPublic());
		db2.addUser(user, userKeys.getPublic());
	
		BigInteger r = new BigInteger(1024, new Random(0));
		BigInteger rInverse = r.modInverse(p.getZr().getOrder());
		Group2Element xMark = null;//hashToFieldElement(pw, p.getG2()).pow(r);
		
		OPRFResponse response1 = handler1.performOPRF(ssid, user, xMark);
		OPRFResponse response12 = handler2.performOPRF(ssid, user, xMark);
		Element yInversed = response1.getY().duplicate().pow(rInverse);
		Element yInversed2 = response12.getY().duplicate().pow(rInverse);
		Element ymark = yInversed2.duplicate().mul(yInversed);
		byte[] firstBytes = ymark.toBytes();
		assertThat(response1.getSsid(), is(ssid));

		r = new BigInteger(modulus.bitLength(), new Random(0)).mod(modulus);
		rInverse = r.modInverse(p.getZr().getOrder());
		xMark = null;//hashToFieldElement(pw, p.getG2()).pow(r);
		new Random(2).nextBytes(rawssid);
		ssid = Base64.encodeBase64String(rawssid);
		
		OPRFResponse response2 = handler1.performOPRF(ssid, user, xMark);
		OPRFResponse response22 = handler2.performOPRF(ssid, user, xMark);
		yInversed = response2.getY().duplicate().pow(rInverse);
		yInversed2 = response22.getY().duplicate().pow(rInverse);
		Element ymark2 = yInversed2.duplicate().mul(yInversed);
		byte[] secondBytes = ymark2.toBytes();		

		assertThat(firstBytes, is(secondBytes));
		assertThat(response2.getSsid(), is(ssid));

	}
*/	
	/*	
	List<FullPastaIdP> idps = new ArrayList<FullPastaIdP>();

	KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
	KeyPair pair = keyGen.generateKeyPair();
	RSAPrivateCrtKeyImpl pk = (RSAPrivateCrtKeyImpl)pair.getPrivate();
	BigInteger phiN = pk.getPrimeP().subtract(BigInteger.ONE).multiply(pk.getPrimeExponentQ().subtract(BigInteger.ONE));
	BigInteger d = pk.getPrivateExponent();
	
	BigInteger[] keyShares = new BigInteger[2];
	keyShares[0]=BigInteger.probablePrime(d.bitLength(), new Random(0)).mod(phiN);
	keyShares[1] = d.subtract(keyShares[0]);

	PastaDatabase db1 = new InMemoryPastaDatabase();
	PastaDatabase db2 = new InMemoryPastaDatabase();
	FullPastaIdP idp1 = new FullPastaIdP(db1, 0);
	FullPastaIdP idp2 = new FullPastaIdP(db2, 1);
	idps.add(idp1);
	idps.add(idp2);
	
	BigInteger[][] blindings = new BigInteger[2][2];
	blindings[0] = new BigInteger[2];
	blindings[1] = new BigInteger[2];
	
	BigInteger current = BigInteger.probablePrime(pk.getModulus().bitCount(), new Random(0)).mod(pk.getModulus());
	blindings[0][1] = current;
	blindings[1][0] = current;

	List<FullPastaIdP> others1 = new ArrayList<FullPastaIdP>();
	others1.add(idp2);
	List<FullPastaIdP> others2 = new ArrayList<FullPastaIdP>();
	others2.add(idp1);
	idp1.setup(new RSASharedKey(pk.getModulus(), keyShares[0], pk.getPublicExponent()), p, 
					blindings[0], others1);
	idp2.setup(new RSASharedKey(pk.getModulus(), keyShares[0], pk.getPublicExponent()), p, 
			blindings[1], others2);
*/	
	
//	@Test
//	public void testGenerateNonce() {
//		byte[] nonce = pestoHandler.generateNonce("user2");
//		byte[] fromDB = db.getSalt("user2");
//		assertThat(nonce, is(fromDB));
//	}
//
	@Test
	public void testSimpleVerification() throws Exception{
		long salt = System.currentTimeMillis();
		byte[] nonce = crypto.constructNonce("user1", salt);
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(userKeys.getPrivate());
		sig.update(nonce);
		sig.update("user1".getBytes());
		byte[] signature =  sig.sign();

		boolean t = pestoHandler.authenticate("user1", salt, signature);
		assertThat(t, is(true));
	}

	@Test
	public void testVerificationBadNonce() throws Exception{
		long salt = 0;
		ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES);
		buffer.putLong(salt);
		byte[] rawssid = buffer.array();
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(userKeys.getPrivate());
		sig.update(rawssid);
		sig.update("user1".getBytes());
		byte[] signature =  sig.sign();

		boolean t = pestoHandler.authenticate("user1", salt, signature);
		assertThat(t, is(false));
	}

	@Test
	public void testVerificationBadNonceAndKey() throws Exception{
		long salt = 0;
		ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES);
		buffer.putLong(salt);
		byte[] rawssid = buffer.array();
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();

		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair.getPrivate());
		sig.update(rawssid);
		sig.update("user1".getBytes());
		byte[] signature =  sig.sign();

		boolean t = pestoHandler.authenticate("user1", salt, signature);
		assertThat(t, is(false));
	}

	@Test
	public void testVerificationBadKey() throws Exception{
		long salt = System.currentTimeMillis();
		ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES);
		buffer.putLong(salt);
		byte[] rawssid = buffer.array();
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();

		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair.getPrivate());
		sig.update(rawssid);
		sig.update("user1".getBytes());
		byte[] signature =  sig.sign();

		boolean t = pestoHandler.authenticate("user1", salt, signature);
		assertThat(t, is(false));
	}

	@Test
	public void testVerificationNoUser() throws Exception{
		long salt = System.currentTimeMillis();
		byte[] nonce = crypto.constructNonce("UnknownUser", salt);

		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(userKeys.getPrivate());
		sig.update(nonce);
		sig.update("user1".getBytes());
		byte[] signature =  sig.sign();

		boolean t = pestoHandler.authenticate("userX", salt, signature);
		assertThat(t, is(false));
	}

	@Test
	public void testVerificationBadUser() throws Exception{
		long salt = System.currentTimeMillis();
		ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES);
		buffer.putLong(salt);
		byte[] rawssid = buffer.array();

		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		db.addUser("userX", pair.getPublic(), salt);
		
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(userKeys.getPrivate());
		sig.update(rawssid);
		sig.update("user1".getBytes());
		byte[] signature =  sig.sign();

		boolean t = pestoHandler.authenticate("userX", salt, signature);
		assertThat(t, is(false));
	}
	
	
	@Test(expected=ExistingUserException.class)
	public void testFinishRegistrationReplayUser() throws Exception{
		String user = "user1";

		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		byte[] rawssid = new byte[32];
		new Random(1).nextBytes(rawssid);
		String ssid = Base64.encodeBase64String(rawssid);
		
		//TODO FIXME
		ECP2 x = ECP2.generator();
		pestoHandler.performOPRF(ssid, user, x);
		
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair.getPrivate());
		sig.update(user.getBytes());
		sig.update(rawssid);
		byte[] signature = sig.sign();
		
		pestoHandler.finishRegistration(user, pair.getPublic(), signature, salt, null);
		
		fail();
	}
	
	@Test(expected=UserCreationFailedException.class)
	public void testFinishRegistrationBadSignature() throws Exception{
		String user = "user2";

		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		byte[] rawssid = new byte[32];
		new Random(1).nextBytes(rawssid);
		String ssid = Base64.encodeBase64String(rawssid);
		//TODO FIXME
		ECP2 x = ECP2.generator();
		pestoHandler.performOPRF(ssid, user, x);
		
		
		KeyPair pair2 = keyGen.generateKeyPair();
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair2.getPrivate());
		sig.update(user.getBytes());
		sig.update(rawssid);
		byte[] signature = sig.sign();
		
		pestoHandler.finishRegistration(user, pair.getPublic(), signature, salt, null);
		
		fail();
	}
	
/*	@Test
	public void testSimpleProveId() throws Exception{
		byte[][] nonces = new byte[1][];
		nonces[0] = pastaHandler.generateNonce("user1");
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(userKeys.getPrivate());
		sig.update("user1".getBytes());
		sig.update(nonces[0]);	
		byte[] signature =  sig.sign();

		Map<String, Object> attributes = new HashMap<String, Object>();
		attributes.put("name", "John");
		attributes.put("country", "dk");
		
		IdentityProof idProof = new IdentityProof("signature", attributes);

		pastaHandler.proveId("user1", nonces, signature, idProof);
		
		Map<String, Object> result = db.getAttributes("user1");
		assertThat(result.size(), is(2));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}

	@Test(expected=UserCreationFailedException.class)
	public void testProveIdBadKey() throws Exception{
		byte[][] nonces = new byte[1][];
		nonces[0] = pastaHandler.generateNonce("user1");
		
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();

		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(pair.getPrivate());
		sig.update("user1".getBytes());
		sig.update(nonces[0]);	
		byte[] signature =  sig.sign();

		Map<String, Object> attributes = new HashMap<String, Object>();
		attributes.put("name", "John");
		attributes.put("country", "dk");
		
		IdentityProof idProof = new IdentityProof("signature", attributes);

		pastaHandler.proveId("user1", nonces, signature, idProof);
		fail();
	}
*/
	/*
		
	@Test(expected=Exception.class)
	public void testDuplicateUserSamePW() throws Exception{
		String user = "User1";
		PasswordAuthentication userAndPassword = new PasswordAuthentication(user, "test1234");
		pastaHandler.createUser(userAndPassword);
		fail();
	}
	
	@Test(expected=Exception.class)
	public void testDuplicateUserDifferentPW() throws Exception{
		String user = "User1";
		PasswordAuthentication userAndPassword = new PasswordAuthentication(user, "Password2");
		pastaHandler.createUser(userAndPassword);
		fail();
	}
	

*/
	@Test(expected=UserCreationFailedException.class)
	public void testAddAttributesNoUser() throws Exception {
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));

		IdentityProof idProof = new IdentityProof("signature", attributes);
		
		pestoHandler.addAttributes("UserX", idProof);
		fail();
	}
	/*
	@Test
	public void testCreateAndProveId() throws Exception {
		InMemoryPastaDatabase db = new InMemoryPastaDatabase();
		PastaAuthenticationHandler pwh = new PastaAuthenticationHandler(db, 0, new Random(0));

		PasswordAuthentication userAndPassword = new PasswordAuthentication("UserX", "test1234");
		Map<String, Object> attributes = new HashMap<String, Object>();
		attributes.put("name", "John");
		attributes.put("country", "dk");
		attributes.put("age", "10");
		attributes.put("height", "1.8");

		IdentityProof idProof = new IdentityProof("signature", attributes);

		pwh.createUserAndProveId(userAndPassword, idProof);

		Map<String, Object> result = db.getAttributes("UserX");
		assertThat(result.size(), is(4));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}
	*/
	@Test
	public void testValidateAssertions() throws Exception {
		InMemoryPestoDatabase db = InMemoryPestoDatabase.getInstance();
		PestoAuthenticationHandler pwh = new PestoAuthenticationHandler(db, 0, new SoftwareServerCryptoModule(new SecureRandom()));

		db.addUser("UserX", null,1);
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));
		db.addAttributes("UserX",attributes);
		
		List<String> claim = new LinkedList<String>();
		claim.add("country");
		claim.add("age");
		claim.add("height");
		Map<String, Attribute> result = pwh.validateAssertions("UserX", claim);
		
		
		assertThat(result.size(), is(3));
		for(String s: claim) {
			assertThat(result.get(s), is(db.getAttributes("UserX").get(s)));
		}
	}
	
	@Test(expected=Exception.class)
	public void testValidateAssertionsNoAttribute() throws Exception {
		InMemoryPestoDatabase db = InMemoryPestoDatabase.getInstance();
		PestoAuthenticationHandler pwh = new PestoAuthenticationHandler(db, 0, null);

		db.addUser("UserX", null,1);
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));
		db.addAttributes("UserX",attributes);
		
		List<String> claim = new LinkedList<String>();
		claim.add("country");
		claim.add("age");
		claim.add("nationality");
		pwh.validateAssertions("UserX", claim);
		fail();
	}
	
}
