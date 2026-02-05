package eu.olympus.server;

import eu.olympus.server.interfaces.PestoDatabase;
import eu.olympus.server.rest.PestoIdPServlet;
import eu.olympus.server.rest.RESTIdPServer;
import eu.olympus.server.storage.InMemoryPestoDatabase;

import java.util.LinkedList;
import java.util.List;

public class RunPestoServer {

	public static void main(String[] args) throws Exception {
		if(args.length<2) {
			System.out.println("Minimum parameters are port and id, ie. execute \"main 999 1\" to run server 1 on port 999");
			System.out.println("In order to activate TLS, also specify TLS port, certpath, kspw and kmpw");
			System.out.println("eg. \"main 999 1 998 keystore.jks pass1234 pass1234\" to run server unsecured on port 999, tls on 998 using keystore.jks as cert");
			return;
		}
		int port = 9090;
		int id = 0;
		try{
			port = Integer.parseInt(args[0]);
			id = Integer.parseInt(args[1]);
		} catch(Exception e) {
			System.out.println("Problems detected: using port "+port +" and id "+id);
		}
		int tlsport = 0;
		String keystore = null;
		String kspw = null;
		String kmpw = null;
		try{
			tlsport = Integer.parseInt(args[2]);
			keystore = args[3];
			kspw = args[4];
			kmpw = args[5];
		} catch(Exception e) {
			System.out.println("No TLS port specified, disabling TLS");
		}

		
		List<String> types =  new LinkedList<>();
		types.add(PestoIdPServlet.class.getCanonicalName());
		PestoDatabase db =  InMemoryPestoDatabase.getInstance();
		PestoIdP idp = null;
		RESTIdPServer restServer = new RESTIdPServer(); //RESTIdPServer.getInstance();
			idp = new PestoIdP(db, id);
		    restServer.setIdP(idp);
		    restServer.start(port, types, tlsport, keystore, kspw, kmpw);
		    while (true) {
		    	
		    }
		    
	}
	
}
