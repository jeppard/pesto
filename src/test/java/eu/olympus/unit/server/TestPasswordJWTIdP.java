package eu.olympus.unit.server;

import static org.hamcrest.core.Is.is;
import static org.hamcrest.core.IsNot.not;
import static org.junit.Assert.assertThat;
import static org.junit.Assert.fail;

import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

import eu.olympus.model.Attribute;
import org.junit.Before;
import org.junit.Test;

import eu.olympus.model.IdentityProof;
import eu.olympus.model.PasswordAuthentication;
import eu.olympus.model.exceptions.UserCreationFailedException;
import eu.olympus.server.PasswordJWTIdP;
import eu.olympus.server.storage.InMemoryUserPasswordDatabase;

public class TestPasswordJWTIdP {
	
	PasswordJWTIdP idp;
	InMemoryUserPasswordDatabase db;
	
	@Before
	public void setup() throws Exception {
		db = new InMemoryUserPasswordDatabase();
		idp = new PasswordJWTIdP(db);
		idp.setup();
	}

	@Test
	public void testSetup() throws Exception {
		// Dummy test for code coverage 
		PasswordJWTIdP idp2 = new PasswordJWTIdP(db);
		idp2.setup();
	}
	
	@Test
	public void testSimpleCreation() throws Exception{
		String user = "User";
		PasswordAuthentication userAndPassword = new PasswordAuthentication(user, "test1234");
		idp.createUser(userAndPassword);
		assertThat(db.getPassword(user), is(String.class));
		assertThat(db.getSalt(user), is(String.class));
	}
	
	@Test
	public void testVerificationNoAssertions() throws Exception{
		PasswordAuthentication userAndPassword = new PasswordAuthentication("User1", "test1234");
		idp.createUser(userAndPassword);
		String token = idp.authenticate(userAndPassword, new LinkedList<String>());
		
		assertThat(token, not("Failed"));
	}

	
	@Test
	public void testVerificationNoKeyGeneration() throws Exception{
		PasswordJWTIdP idp2 = new PasswordJWTIdP(db);

		PasswordAuthentication userAndPassword = new PasswordAuthentication("User1", "test1234");
		idp2.createUser(userAndPassword);
		String token = idp2.authenticate(userAndPassword, new LinkedList<String>());
		
		assertThat(token, is("Failed : IdP not initialized"));
	}
	
	@Test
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

		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));

		IdentityProof idProof = new IdentityProof("signature", attributes);

		idp.createUserAndProveId(userAndPassword, idProof);

		Map<String, Attribute> result = db.getAttributes(user);
		assertThat(result.size(), is(4));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}

	@Test
	public void testProveId() throws Exception {

		PasswordAuthentication userAndPassword = new PasswordAuthentication("UserX", "test1234");
		idp.createUser(userAndPassword);
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));

		
		IdentityProof idProof = new IdentityProof("signature", attributes);
		
		idp.proveId(userAndPassword, idProof);

		Map<String, Attribute> result = db.getAttributes("UserX");
		assertThat(result.size(), is(2));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}
	
	@Test(expected=UserCreationFailedException.class)
	public void testProveIdBadUser() throws Exception {
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));

		IdentityProof idProof = new IdentityProof("signature", attributes);
		
		idp.proveId(new PasswordAuthentication("UserX", "pw"), idProof);
		fail();
	}
	
	@Test
	public void testVerificationWithAssertions() throws Exception{
		PasswordAuthentication userAndPassword = new PasswordAuthentication("UserX", "test1234");
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));

		IdentityProof idProof = new IdentityProof("signature", attributes);
		idp.createUserAndProveId(userAndPassword, idProof);
		
		List<String> claims = new LinkedList<String>();
		claims.add("name");
		String token = idp.authenticate(userAndPassword, claims);
		
		assertThat(token, not("Failed"));
	}

}
