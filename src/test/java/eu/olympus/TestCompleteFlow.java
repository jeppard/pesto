package eu.olympus;

import static org.hamcrest.core.Is.is;
import static org.junit.Assert.assertThat;
import static org.junit.Assert.fail;
import eu.olympus.client.PasswordIdPRESTConnection;
import java.math.BigInteger;
import java.security.*;
import java.util.*;
import eu.olympus.model.Attribute;
import eu.olympus.model.Policy;
import eu.olympus.server.rest.*;
import eu.olympus.server.storage.InMemoryPestoDatabase;
import eu.olympus.verifier.interfaces.Verifier;
import org.junit.Ignore;
import org.junit.Test;
import eu.olympus.client.DistributedRSAClient;
import eu.olympus.client.PasswordJWTClient;
import eu.olympus.client.PestoClient;
import eu.olympus.client.PestoIdPRESTConnection;
import eu.olympus.client.interfaces.UserClient;
import eu.olympus.model.IdentityProof;
import eu.olympus.model.RSASharedKey;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.DistributedRSAIdP;
import eu.olympus.server.PasswordJWTIdP;
import eu.olympus.server.PestoIdP;
import eu.olympus.server.interfaces.PestoDatabase;
import eu.olympus.server.interfaces.UserPasswordDatabase;
import eu.olympus.server.storage.InMemoryUserPasswordDatabase;
import eu.olympus.verifier.JWTVerifier;
import sun.security.rsa.RSAPrivateCrtKeyImpl;

public class TestCompleteFlow {
	
	@Test
	public void testPasswordJWTDirect(){
		UserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordJWTIdP idp = null;
		try {
			idp = new PasswordJWTIdP(db);
		} catch(Exception e) {
			fail("Failed to start IdP");
		}
		List<PasswordJWTIdP> idps = new ArrayList<PasswordJWTIdP>();
		idps.add(idp);
		UserClient client = new PasswordJWTClient(idps);
		try{
			idp.setup();
		} catch(Exception e) {
			fail("Failed to generate key");
		}
		Verifier verifier = new JWTVerifier(idp.getPublicKey());
		testSimpleFlow(client, verifier);
	}

	@Test
	public void testPestoDirect() throws Exception{
		List<PestoIdP> idps = new ArrayList<PestoIdP>();

		int serverCount = 2;
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		RSAPrivateCrtKeyImpl pk = (RSAPrivateCrtKeyImpl)pair.getPrivate();
		BigInteger phiN = pk.getPrimeP().subtract(BigInteger.ONE).multiply(pk.getPrimeExponentQ().subtract(BigInteger.ONE));
		
		BigInteger d = pk.getPrivateExponent();
		
		Random rnd = new SecureRandom();
		BigInteger[] keyShares = new BigInteger[serverCount];
		BigInteger sum = BigInteger.ZERO;
		for(int i=0; i< serverCount-1; i++) {
			keyShares[i]=BigInteger.probablePrime(d.bitLength(), rnd).mod(phiN);
			sum = sum.add(keyShares[i]);
		}
		keyShares[serverCount-1] = d.subtract(sum);
		
		for(int i = 0; i< serverCount; i++) {
			PestoDatabase db = InMemoryPestoDatabase.getInstance();
			PestoIdP idp = null;
			try {
				idp = new PestoIdP(db, i);
			} catch(Exception e) {
				e.printStackTrace();
				
				fail("Failed to start IdP");
			}
			idps.add(idp);
		}
		
		BigInteger[][] blindings = new BigInteger[serverCount][serverCount];
		BigInteger[][] secrets = new BigInteger[serverCount][serverCount];
		for(int i=0; i< serverCount; i++) {
			blindings[i] = new BigInteger[serverCount];
			secrets[i] = new BigInteger[serverCount];
		}
		for(int i=0; i< serverCount; i++) {
			for(int j = i; j<serverCount; j++) {
				if(i != j) {
					BigInteger current = BigInteger.probablePrime(pk.getModulus().bitCount(), rnd).mod(pk.getModulus());
					System.out.println("blind "+i+j+" : "+current);
					blindings[i][j] = current;
					blindings[j][i] = current;
					current = BigInteger.probablePrime(pk.getModulus().bitCount(), rnd).mod(pk.getModulus());
					secrets[i][j] = current;
					secrets[j][i] = current;
				}
			}
		}

		for(int i = 0; i< serverCount; i++) {
			try {
				PestoIdP idp = idps.get(i);
				List<PestoIdP> others = new ArrayList<PestoIdP>();
				others.addAll(idps);
				others.remove(idp);
				
				idp.setup(new RSASharedKey(pk.getModulus(), keyShares[i], pk.getPublicExponent()), 
						blindings[i], secrets[i], others);
			} catch(Exception e) {
				fail("Failed to start IdP");
			}
			
		}

		
		long start = System.currentTimeMillis();		
		UserClient client = new PestoClient(idps);
		long en = System.currentTimeMillis();
		System.out.println("client create took :" +(en-start));

		Verifier verifier = new JWTVerifier(idps.get(0).getPublicKey());
		System.out.println("ready to run the test");
		testSimpleFlow(client, verifier);
	}


	@Test
	public void testPestoREST() throws Exception{
		List<PestoIdPRESTConnection> idps = new ArrayList<PestoIdPRESTConnection>();
		int serverCount = 3;
		
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		RSAPrivateCrtKeyImpl pk = (RSAPrivateCrtKeyImpl)pair.getPrivate();
		BigInteger phiN = pk.getPrimeP().subtract(BigInteger.ONE).multiply(pk.getPrimeExponentQ().subtract(BigInteger.ONE));
		
		BigInteger d = pk.getPrivateExponent();
		
		Random rnd = new SecureRandom();
		BigInteger[] keyShares = new BigInteger[serverCount];
		BigInteger sum = BigInteger.ZERO;

		for(int i=0; i< serverCount-1; i++) {
			keyShares[i]=BigInteger.probablePrime(d.bitLength(), rnd).mod(phiN);
			sum = sum.add(keyShares[i]);
		}
		keyShares[serverCount-1] = d.subtract(sum);
		
		BigInteger[][] blindings = new BigInteger[serverCount][serverCount];
		BigInteger[][] secrets = new BigInteger[serverCount][serverCount];
		for(int i=0; i< serverCount; i++) {
			blindings[i] = new BigInteger[serverCount];
			secrets[i] = new BigInteger[serverCount];
		}
		for(int i=0; i< serverCount; i++) {
			for(int j = i; j<serverCount; j++) {
				if(i != j) {
					
					BigInteger current = BigInteger.probablePrime(pk.getModulus().bitCount(), rnd).mod(pk.getModulus());
					blindings[i][j] = current;
					blindings[j][i] = current;
					current = BigInteger.probablePrime(pk.getModulus().bitCount(), rnd).mod(pk.getModulus());
					secrets[i][j] = current;
					secrets[j][i] = current;
				}
			}
		}

		
		List<RESTIdPServer> servers = new ArrayList<RESTIdPServer>();
		List<String> servlets=new LinkedList<>();
		servlets.add(PestoIdPServlet.class.getCanonicalName());

		int port = 9080;
		for(int i = 0; i< serverCount; i++) {
		
			PestoDatabase db = InMemoryPestoDatabase.getInstance();
			PestoIdP idp = null;
			RESTIdPServer restServer = new RESTIdPServer();
			try {
				idp = new PestoIdP(db, i);
				restServer.setIdP(idp);

				restServer.start(port+i, servlets, 0, null, null, null);
			} catch(Exception e) {
				e.printStackTrace();
				fail("Failed to start IdP");
			}
		
			servers.add(restServer);
			PestoIdPRESTConnection rest = new PestoIdPRESTConnection("http://127.0.0.1:"+(port+i));
			idps.add(rest);
		}
		

		for(int i = 0; i< serverCount; i++) {
			try {
				PestoIdPRESTConnection idp = idps.get(i);
				List<String> others = new ArrayList<String>();
				for(int j = 0; j <serverCount; j++) {
					if(j != i) {
						others.add("http://127.0.0.1:"+(port+j));
					}
				}
				
				idp.setup(new RSASharedKey(pk.getModulus(), keyShares[i], pk.getPublicExponent()), 
						blindings[i], secrets[i], others);
			} catch(Exception e) {
				e.printStackTrace();
				fail("Failed to start IdP");
			}
		}

		
		
		UserClient client = new PestoClient(idps);

		Verifier verifier = new JWTVerifier(idps.get(0).getPublicKey());
		testSimpleFlow(client, verifier);
		for(RESTIdPServer server:servers){
			server.stop();
		}
	}

	@Ignore
	@Test
	public void testPestoRemote() throws Exception{
		List<PestoIdPRESTConnection> idps = new ArrayList<PestoIdPRESTConnection>();
		int serverCount = 2;
		long startTime = System.currentTimeMillis();
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		RSAPrivateCrtKeyImpl pk = (RSAPrivateCrtKeyImpl)pair.getPrivate();
		BigInteger phiN = pk.getPrimeP().subtract(BigInteger.ONE).multiply(pk.getPrimeExponentQ().subtract(BigInteger.ONE));
		BigInteger d = pk.getPrivateExponent();
		
		Random rnd = new SecureRandom();
		BigInteger[] keyShares = new BigInteger[serverCount];
		BigInteger sum = BigInteger.ZERO;

		for(int i=0; i< serverCount-1; i++) {
			keyShares[i]=BigInteger.probablePrime(d.bitLength(), rnd).mod(phiN);
			sum = sum.add(keyShares[i]);
		}
		
		keyShares[serverCount-1] = d.subtract(sum);
		
		BigInteger[][] blindings = new BigInteger[serverCount][serverCount];
		BigInteger[][] secrets = new BigInteger[serverCount][serverCount];
		for(int i=0; i< serverCount; i++) {
			blindings[i] = new BigInteger[serverCount];
			secrets[i] = new BigInteger[serverCount];
		}
		for(int i=0; i< serverCount; i++) {
			for(int j = i; j<serverCount; j++) {
				if(i != j) {
					
					BigInteger current = BigInteger.probablePrime(pk.getModulus().bitCount(), rnd).mod(pk.getModulus());
					blindings[i][j] = current;
					blindings[j][i] = current;
					current = BigInteger.probablePrime(pk.getModulus().bitCount(), rnd).mod(pk.getModulus());
					secrets[i][j] = current;
					secrets[j][i] = current;
				}
			}
		}

		Properties systemProps = System.getProperties();
	    systemProps.put("javax.net.ssl.keyStorePassword","server1");
	    systemProps.put("javax.net.ssl.keyStore","keystore.jks");
	    systemProps.put("javax.net.ssl.trustStore", "keystore.jks");
	    systemProps.put("javax.net.ssl.trustStorePassword","server1");
	    System.setProperties(systemProps);
	
	    javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier(
				new javax.net.ssl.HostnameVerifier(){

				    public boolean verify(String hostname,
				            javax.net.ssl.SSLSession sslSession) {
				        //return hostname.equals("localhost");
				    	return true;
				    }
				});
		System.out.println("creating connections");
//		int port = 9998;
		int port = 9080;
		for(int i = 0; i< serverCount; i++) {

			//PestoIdPRESTConnection rest = new PestoIdPRESTConnection("https://35.177.8.162:443");//+(port+i));
			PestoIdPRESTConnection rest = new PestoIdPRESTConnection("http://127.0.0.1:"+(port+i));
			idps.add(rest);
//			PestoIdPRESTConnection rest2 = new PestoIdPRESTConnection("https://34.244.2.121:443");//+(port+i));
//			idps.add(rest2);
		}
		

		for(int i = 0; i< serverCount; i++) {
			try {
				PestoIdPRESTConnection idp = idps.get(i);
				List<String> others = new ArrayList<String>();
				for(int j = 0; j <serverCount; j++) {
					if(j != i) {
						others.add("http://127.0.0.1:"+(port+j));
					}
					/*if(i == 0) {
						others.add("https://34.244.2.121:443");//"+(port+j));
					} else {
						others.add("https://35.177.8.162:443");
					}*/
						
				}
				System.out.println("setting up server "+i);
				long s1 = System.currentTimeMillis();
				idp.setup(new RSASharedKey(pk.getModulus(), keyShares[i], pk.getPublicExponent()), 
						blindings[i], secrets[i], others);
				System.out.println("finished with server "+i+ "("+(System.currentTimeMillis()-s1)+")");
			} catch(Exception e) {
				e.printStackTrace();
				fail("Failed to start IdP");
			}
		}

		
		
		UserClient client = new PestoClient(idps);
		Verifier verifier = new JWTVerifier(idps.get(0).getPublicKey());
		System.out.println("setup took "+(System.currentTimeMillis()-startTime)+" ms");
		testSimpleFlow(client, verifier);
	}


	
	
	
	@Test
	public void testDistributedRSADirect() throws Exception{
		List<DistributedRSAIdP> idps = new ArrayList<DistributedRSAIdP>();

		int serverCount = 2;
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		KeyPair pair = keyGen.generateKeyPair();
		RSAPrivateCrtKeyImpl pk = (RSAPrivateCrtKeyImpl)pair.getPrivate();
		BigInteger phiN = pk.getPrimeP().subtract(BigInteger.ONE).multiply(pk.getPrimeExponentQ().subtract(BigInteger.ONE));
		
		BigInteger d = pk.getPrivateExponent();
		
		Random rnd = new SecureRandom();
		BigInteger[] keyShares = new BigInteger[serverCount];
		BigInteger sum = BigInteger.ZERO;
		for(int i=0; i< serverCount-1; i++) {
			keyShares[i]=BigInteger.probablePrime(d.bitLength(), rnd).mod(phiN);
			sum = sum.add(keyShares[i]);
		}
		keyShares[serverCount-1] = d.subtract(sum);
		//keyShares[2] = d.subtract(keyShares[0].add(keyShares[1])); works for 3 party

		for(int i = 0; i< serverCount; i++) {
			UserPasswordDatabase db = new InMemoryUserPasswordDatabase();
			DistributedRSAIdP idp = null;
			try {
				idp = new DistributedRSAIdP(db, i);
				idp.setup(new RSASharedKey(pk.getModulus(), keyShares[i], pk.getPublicExponent()), null);
			} catch(Exception e) {
				fail("Failed to start IdP");
			}
			idps.add(idp);
		}

		UserClient client = new DistributedRSAClient(idps);

		Verifier verifier = new JWTVerifier(idps.get(0).getPublicKey());
		testSimpleFlow(client, verifier);
	}


	@Ignore
	@Test
	public void testPasswordJWTRemote() throws Exception {
		int port = 9080;
		
		List<PasswordJWTIdP> idps = new ArrayList<PasswordJWTIdP>();
		PasswordJWTIdP rest = new PasswordIdPRESTConnection("http://127.0.0.1:"+port);
		rest.setup();
		idps.add(rest);
		
		PublicKey key = rest.getPublicKey();
		Verifier verifier = new JWTVerifier(key);
		UserClient client = new PasswordJWTClient(idps);
		testSimpleFlow(client, verifier);
	}
	
	@Test
	public void testPasswordJWTREST() throws Exception {
		int port = 9090;
		UserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordJWTIdP idp = null;
		RESTIdPServer restServer = RESTIdPServer.getInstance();
		List<String> servlets=new LinkedList<>();
		servlets.add(PasswordIdPServlet.class.getCanonicalName());
		try {
			idp = new PasswordJWTIdP(db);
			idp.setup();
		    restServer.setIdP(idp);
		    restServer.start(port, servlets, 0, null, null, null);
		} catch(Exception e) {
			e.printStackTrace();
			fail("Failed to start IdP" + e);
		}
	    	    
	    
		
		List<PasswordJWTIdP> idps = new ArrayList<PasswordJWTIdP>();
		PasswordJWTIdP rest = new PasswordIdPRESTConnection("http://127.0.0.1:"+port);
		
		idps.add(rest);
		
		PublicKey key = idp.getPublicKey();
		Verifier verifier = new JWTVerifier(key);
		UserClient client = new PasswordJWTClient(idps);
		
		testSimpleFlow(client, verifier);
		
		try {
			restServer.stop();
		} catch (Exception e) {
			e.printStackTrace();
		}
	}


	public void testSimpleFlow(UserClient client, Verifier verifier) {
		try{
			client.createUser("user_1", "password");
		} catch(UserCreationFailedException e) {
			fail("Failed to create user");
		}
		long creation = System.currentTimeMillis();
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("Name", new Attribute("John Doe"));
		attributes.put("Nationality", new Attribute("DK"));
		attributes.put("Age",new Attribute(22));
		
		try {
			client.proveIdentity("user_1", "password", new IdentityProof("proof", attributes));
		} catch(UserCreationFailedException e) {
			e.printStackTrace();
			fail("Failed to prove identity: " + e);
		}

		Set<String> revealAttributes = new HashSet<String>();
		revealAttributes.add("Name");
		revealAttributes.add("Age");
		Policy policy=new Policy(revealAttributes);
		
		String token = client.authenticate("user_1", "password", policy);
		assertThat(verifier.verify(token), is(true));

	}
}
