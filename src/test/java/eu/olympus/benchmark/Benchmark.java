/*
 * inspiration from 
 * https://www.javacodegeeks.com/2016/12/adding-microbenchmarking-build-process.html
 * and
 * https://www.mkyong.com/java/java-jmh-benchmark-tutorial/
 */

package eu.olympus.benchmark;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.*;

/*
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;
import org.openjdk.jmh.runner.Runner;
import org.openjdk.jmh.runner.RunnerException;
import org.openjdk.jmh.runner.options.Options;
import org.openjdk.jmh.runner.options.OptionsBuilder;
*/


import eu.olympus.client.PestoClient;
import eu.olympus.client.PestoIdPRESTConnection;
import eu.olympus.client.interfaces.UserClient;
import eu.olympus.model.Policy;
import eu.olympus.model.RSASharedKey;
import eu.olympus.verifier.JWTVerifier;
import eu.olympus.verifier.interfaces.Verifier;
import sun.security.rsa.RSAPrivateCrtKeyImpl;
import eu.olympus.model.Attribute;

public class Benchmark {
	
	
	private static final int ITERATIONS = 30;
	private static final int WARMUP = 30;
	
	private static String user = "username";
	private static String password = "password";
	private static UserClient client;
	private static Verifier verifier;

	public static void main(String[] args) throws Exception {
		List<String> servIPs = new ArrayList<String>(2);
		servIPs.add(args[0]);
		servIPs.add(args[1]);
		List<PestoIdPRESTConnection> idps = new ArrayList<PestoIdPRESTConnection>();
		setup(servIPs, idps);

		List<Long> times;
		System.out.println("Executing " + ITERATIONS + " time each with " + WARMUP + " warmups");
		//
		times = benchmarkCreateUser();
		System.out.println("Create user average time is " + avg(times) + "ms with std " + std(times));
		//
		times = benchmarkAuthenticate();
		System.out.println("Authenticate average time is " + avg(times) + "ms with std " + std(times));
	}

	private static void setup(List<String> servIps, List<PestoIdPRESTConnection> idps) throws Exception {
		int serverCount = servIps.size();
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
		int port = 9998;
		for(int i = 0; i< serverCount; i++) {

			PestoIdPRESTConnection rest = new PestoIdPRESTConnection("https://" + servIps.get(i) + ":"+(port+i));
			idps.add(rest);
		}


		for(int i = 0; i< serverCount; i++) {
			try {
				PestoIdPRESTConnection idp = idps.get(i);
				List<String> others = new ArrayList<String>();
				for(int j = 0; j <serverCount; j++) {
					if(j != i) {
						others.add("https://" + servIps.get(j) + ":"+(port+j));
					}
				}
				System.out.println("setting up server "+i);
				long s1 = System.currentTimeMillis();
				idp.setup(new RSASharedKey(pk.getModulus(), keyShares[i], pk.getPublicExponent()),
						blindings[i], secrets[i], others);
				System.out.println("finished with server "+i+ "("+(System.currentTimeMillis()-s1)+")");
			} catch(Exception e) {
				e.printStackTrace();
				System.out.println("Failed to start IdP");
			}
		}
		client = new PestoClient(idps);
		verifier = new JWTVerifier(idps.get(0).getPublicKey());
		System.out.println("setup took "+(System.currentTimeMillis()-startTime)+" ms");
	}

	 private static double avg(List<Long> times) {
		 double sum = 0;
		 for (int i = 0; i < times.size(); i++) {
			 sum += times.get(i).doubleValue();
		}
		 return sum/times.size();
	}

	private static double std(List<Long> times) {
		double avg = avg(times);
		double squaredDiff = 0.0;
		double sum = 0;
		for (int i = 0; i < times.size(); i++) {
			squaredDiff += (avg - times.get(i).doubleValue()) * (avg - times.get(i).doubleValue());
		}
		return Math.sqrt(squaredDiff/times.size());
	}
	 
	 private static List<Long> benchmarkCreateUser() throws Exception{

			List<Long> times = new ArrayList<>(ITERATIONS);
			long startTime = 0;
			long endTime = 0;
			for (int i = 0; i < ITERATIONS + WARMUP; i++) {
				startTime = java.lang.System.currentTimeMillis();
				client.createUser(user+i, password);
				endTime = java.lang.System.currentTimeMillis();
				Thread.sleep(20);
				if(i >= WARMUP){
					times.add(endTime - startTime);
				}
			}
			return times;
	 }
	 
	 private static List<Long> benchmarkAuthenticate() throws Exception{
		 List<Long> times = new ArrayList<>(ITERATIONS);
		 Map<String, Attribute> attributes = new HashMap<>();
		 attributes.put("Name", new Attribute("Jon Doe"));
		 attributes.put("Nationality", new Attribute("DK"));

		 long startTime = 0;
		 long endTime = 0;
		 for (int i = 0; i < ITERATIONS + WARMUP; i++) {
			 startTime = java.lang.System.currentTimeMillis();
			 Set<String> list = new HashSet<>();
//			 list.add("Name");
			 client.authenticate(user+i, password, new Policy(list));
			 endTime = java.lang.System.currentTimeMillis();
			 Thread.sleep(20);
			 if(i >= WARMUP){
				 times.add(endTime - startTime);
			 }
		}
		 return times;
	 }
}
