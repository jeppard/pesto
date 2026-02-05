package eu.olympus.unit.client;

import static org.hamcrest.core.Is.is;
import static org.hamcrest.core.IsCollectionContaining.hasItem;
import static org.junit.Assert.assertThat;

import java.security.PublicKey;
import java.util.*;

import eu.olympus.client.PasswordJWTClient;
import eu.olympus.model.*;
import org.junit.BeforeClass;
import org.junit.Test;

import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PasswordJWTIdP;

public class TestPasswordJWTClient {

	private String user = "username";
	private String password = "password";
	private String signature = "signature";
	private static Map<String, Attribute> attributes = new HashMap<>();
	private static List<String> claims = new LinkedList<String>();
	
	PasswordJWTIdP dummyIdP = new PasswordJWTIdP(null) {
		
		public void setup(Object cryptoParams, List<ServerInfo> serverSetup) {}

		@Override
		public PublicKey getPublicKey() {
			return null;
		}


		public void createUser(PasswordAuthentication creationData) throws UserCreationFailedException {
			assertThat(creationData.getUsername(), is(user));
			assertThat(creationData.getPassword(), is(password));
		}


		public void createUserAndProveId(PasswordAuthentication creationData, IdentityProof idProof)
				throws UserCreationFailedException {
			assertThat(creationData.getUsername(), is(user));
			assertThat(creationData.getPassword(), is(password));
			assertThat(idProof.getSignature(), is(signature));
			assertThat(idProof.getAttributes().size(), is(2));
			for(String s : idProof.getAttributes().keySet()){
				assertThat(idProof.getAttributes().get(s), is(attributes.get(s)));
			}
		}


		public void proveId(PasswordAuthentication authenticationData, IdentityProof idProof)
				throws UserCreationFailedException {
			assertThat(authenticationData.getUsername(), is(user));
			assertThat(authenticationData.getPassword(), is(password));
			assertThat(idProof.getSignature(), is(signature));
			assertThat(idProof.getAttributes().size(), is(2));
			for(String s : idProof.getAttributes().keySet()){
				assertThat(idProof.getAttributes().get(s), is(attributes.get(s)));
			}
		}


		public String authenticate(PasswordAuthentication authenticationData, List<String> assertion) {
			assertThat(authenticationData.getUsername(), is(user));
			assertThat(authenticationData.getPassword(), is(password));
			for(String s: assertion) {
			}
			for(String s : claims){
				assertThat(assertion, hasItem(s));
			}
			return "Dummy-Authenticate";
		}
		
	};
	
	@BeforeClass
	public static void setup(){
		claims.add("name");
		claims.add("age");
		attributes.put("name", new Attribute("John"));
		attributes.put("age", new Attribute(22));
	}
	

	@Test
	public void testCreateUser() throws UserCreationFailedException {
		List<PasswordJWTIdP> servers = new LinkedList<>();
		servers.add(dummyIdP);
		PasswordJWTClient client = new PasswordJWTClient(servers);
		client.createUser(user, password);
	}

	
	@Test
	public void testCreateUserAndProveIdentity() throws UserCreationFailedException {
		List<PasswordJWTIdP> servers = new LinkedList<>();
		servers.add(dummyIdP);
		PasswordJWTClient client = new PasswordJWTClient(servers);
		client.createUserAndProveIdentity(user, password, new IdentityProof(signature, attributes));
	}
	
	@Test
	public void testProveIdentity() throws UserCreationFailedException {
		List<PasswordJWTIdP> servers = new LinkedList<>();
		servers.add(dummyIdP);
		PasswordJWTClient client = new PasswordJWTClient(servers);
		client.proveIdentity(user, password, new IdentityProof(signature, attributes));
	}
	
	@Test
	public void testAuthenticate() throws UserCreationFailedException {
		List<PasswordJWTIdP> servers = new LinkedList<>();
		servers.add(dummyIdP);
		PasswordJWTClient client = new PasswordJWTClient(servers);
		Policy policy =new Policy(new HashSet<>(claims));
		String reply = client.authenticate(user, password, policy);
		assertThat(reply, is("Dummy-Authenticate"));
	}
}
