package eu.olympus.unit.server;

import static org.hamcrest.core.Is.is;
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
import eu.olympus.server.PasswordHandler;
import eu.olympus.server.interfaces.Storage;
import eu.olympus.server.storage.InMemoryUserPasswordDatabase;

public class TestPasswordHandler {
	
	PasswordHandler pwHandler;
	
	@Before
	public void setup() throws Exception{
		pwHandler = new PasswordHandler(new InMemoryUserPasswordDatabase());
		PasswordAuthentication userAndPassword = new PasswordAuthentication("User1", "test1234");
		pwHandler.createUser(userAndPassword);
	}

	@Test(expected=Exception.class)
	public void testBadConstructor() throws Exception {
		new PasswordHandler(new Storage(){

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
			public void addAttributes(String username, Map<String, Attribute> newAttributes) {

			}
		});
		fail();
	}
	
	@Test
	public void testSimpleCreation() throws Exception{
		String user = "User5";
		InMemoryUserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordHandler pwh = new PasswordHandler(db);


		PasswordAuthentication userAndPassword = new PasswordAuthentication(user, "test1234");
		pwh.createUser(userAndPassword);
		assertThat(db.getPassword(user), is(String.class));
		assertThat(db.getSalt(user), is(String.class));
	}
	
	@Test
	public void testSimpleVerification(){

		PasswordAuthentication userAndPassword = new PasswordAuthentication("User1", "test1234");
		boolean t = pwHandler.authenticate(userAndPassword);
		assertThat(t, is(true));
	}
	
	@Test
	public void testBadUserAndPassword(){
		PasswordAuthentication userAndPassword = new PasswordAuthentication("User2", "password");
		boolean t = pwHandler.authenticate(userAndPassword);
		assertThat(t, is(false));
	}
	
	@Test
	public void testBadUser(){
		PasswordAuthentication userAndPassword = new PasswordAuthentication("User2", "test1234");
		boolean t = pwHandler.authenticate(userAndPassword);
		assertThat(t, is(false));
	}

	@Test
	public void testBadPassword(){
		PasswordAuthentication userAndPassword = new PasswordAuthentication("User1", "password");
		boolean t = pwHandler.authenticate(userAndPassword);
		assertThat(t, is(false));
	}
	
	@Test(expected=Exception.class)
	public void testDuplicateUserSamePW() throws Exception{
		String user = "User1";
		PasswordAuthentication userAndPassword = new PasswordAuthentication(user, "test1234");
		pwHandler.createUser(userAndPassword);
		fail();
	}
	
	@Test(expected=Exception.class)
	public void testDuplicateUserDifferentPW() throws Exception{
		String user = "User1";
		PasswordAuthentication userAndPassword = new PasswordAuthentication(user, "Password2");
		pwHandler.createUser(userAndPassword);
		fail();
	}
	
	@Test
	public void testAddAttributes() throws Exception {
		InMemoryUserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordHandler pwh = new PasswordHandler(db);


		PasswordAuthentication userAndPassword = new PasswordAuthentication("UserX", "test1234");
		pwh.createUser(userAndPassword);
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		
		IdentityProof idProof = new IdentityProof("signature", attributes);
		
		pwh.addAttributes("UserX", idProof);

		Map<String, Attribute> result = db.getAttributes("UserX");
		assertThat(result.size(), is(2));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}

	@Test(expected=UserCreationFailedException.class)
	public void testAddAttributesNoUser() throws Exception {

		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));

		IdentityProof idProof = new IdentityProof("signature", attributes);
		
		pwHandler.addAttributes("UserX", idProof);
		fail();
	}

	@Test
	public void testCreateAndProveId() throws Exception {
		InMemoryUserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordHandler pwh = new PasswordHandler(db);

		PasswordAuthentication userAndPassword = new PasswordAuthentication("UserX", "test1234");
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));

		IdentityProof idProof = new IdentityProof("signature", attributes);

		pwh.createUserAndProveId(userAndPassword, idProof);

		Map<String, Attribute> result = db.getAttributes("UserX");
		assertThat(result.size(), is(4));
		for(String s: result.keySet()) {
			assertThat(result.get(s), is(attributes.get(s)));
		}
	}

	@Test
	public void testValidateAssertions() throws Exception {
		InMemoryUserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordHandler pwh = new PasswordHandler(db);

		db.addUser("UserX", "salt", "password");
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
		InMemoryUserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordHandler pwh = new PasswordHandler(db);

		db.addUser("UserX", "salt", "password");
		Map<String, Attribute> attributes = new HashMap<>();
		attributes.put("name", new Attribute("John"));
		attributes.put("country", new Attribute("dk"));
		attributes.put("age", new Attribute(10));
		attributes.put("height", new Attribute(180));
		
		List<String> claim = new LinkedList<String>();
		claim.add("country");
		claim.add("age");
		claim.add("nationality");
		pwh.validateAssertions("UserX", claim);
		fail();
	}

}
