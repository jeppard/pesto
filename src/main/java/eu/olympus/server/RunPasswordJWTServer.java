package eu.olympus.server;

import eu.olympus.server.interfaces.UserPasswordDatabase;
import eu.olympus.server.rest.PasswordIdPServlet;
import eu.olympus.server.rest.PestoIdPServlet;
import eu.olympus.server.rest.RESTIdPServer;
import eu.olympus.server.storage.InMemoryUserPasswordDatabase;

import java.util.LinkedList;
import java.util.List;

public class RunPasswordJWTServer {

	public static void main(String[] args) throws Exception {
		if(args.length<1) {
			System.out.println("Minimum parameters are port and id, ie. execute \"main 999\" to run server on port 999");
			System.out.println("In order to activate TLS, also specify TLS port, certpath, kspw and kmpw");
			System.out.println("eg. \"main 999 998 keystore.jks pass1234 pass1234\" to run server unsecured on port 999, tls on 998 using keystore.jks as cert");
			return;
		}
		int port = 9090;
		try{
			port = Integer.parseInt(args[0]);
		} catch(Exception e) {
			System.out.println("No port was provided, using port "+port);
		}
		
		int tlsport = 0;
		String keystore = null;
		String kspw = null;
		String kmpw = null;
		try{
			tlsport = Integer.parseInt(args[1]);
			keystore = args[2];
			kspw = args[3];
			kmpw = args[4];
		} catch(Exception e) {
			System.out.println("No TLS port specified, disabling TLS");
		}

		List<String> types =  new LinkedList<>();
		types.add(PestoIdPServlet.class.getCanonicalName());
		String type = PasswordIdPServlet.class.getCanonicalName();
		UserPasswordDatabase db = new InMemoryUserPasswordDatabase();
		PasswordJWTIdP idp = null;
		RESTIdPServer restServer = RESTIdPServer.getInstance();
			idp = new PasswordJWTIdP(db);
		    restServer.setIdP(idp);
		    restServer.start(port, types, tlsport, keystore, kspw, kmpw);
		    while (true) {
		    	
		    }
		    
	}
	
}
