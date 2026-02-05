package eu.olympus.server.rest;

import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.eclipse.jetty.util.ssl.SslContextFactory;

import eu.olympus.server.interfaces.VirtualIdP;

import java.util.List;


public class RESTIdPServer {
	private Server server;
	
	private static RESTIdPServer myself = null;
	
	private VirtualIdP idp;
	
	public RESTIdPServer(){
	}
	
	public void setIdP(VirtualIdP idp){
		this.idp = idp; 
	}

	public VirtualIdP getIdP(){
		return this.idp; 
	}
	
	public static RESTIdPServer getInstance() {
		if(myself == null) {
			myself = new RESTIdPServer();
			return myself;
		} else {
			return myself;
		}
	}
	
    public void start(int port, List<String> types, int tlsPort, String certPath, String ksPassword, String kmPassword) throws Exception {
    	System.out.println("STARTING REST IdP SERVER :" +port +"-" +idp);
        ServletContextHandler context = new ServletContextHandler(ServletContextHandler.SESSIONS);
        context.setContextPath("/");
        context.setAttribute("idp", idp);

        
        server = new Server();
        ServerConnector connector = new ServerConnector(server);

  		connector.setPort(port);
  		Connector[] connectors = new Connector[1]; 
  		connectors[0] = connector;
  		if(certPath != null) {
  			connectors = new Connector[2];
  			connectors[0] = connector;
  			HttpConfiguration https = new HttpConfiguration();

  			https.addCustomizer(new SecureRequestCustomizer());

  			SslContextFactory sslContextFactory = new SslContextFactory();


 		//sslContextFactory.setKeyStorePath("/home/mstaus/projekter/olympus/clientkeystore.jks");
  			sslContextFactory.setKeyStorePath(certPath);

  			sslContextFactory.setKeyStorePassword(ksPassword);

  			sslContextFactory.setKeyManagerPassword(kmPassword);

  			ServerConnector sslConnector = new ServerConnector(server,
  					new SslConnectionFactory(sslContextFactory, "http/1.1"),
  					new HttpConnectionFactory(https));

  			sslConnector.setPort(tlsPort);
  			connectors[1] = sslConnector;
  		}
  		
 		server.setConnectors(connectors);
         //*/
        
        
        server.setHandler(context);

        ServletHolder jerseyServlet = context.addServlet(
        		org.glassfish.jersey.servlet.ServletContainer.class, "/*");
        jerseyServlet.setInitOrder(0);
        // Tells the Jersey Servlet which REST service/class to load.
		jerseyServlet.setInitParameter(
				"jersey.config.server.provider.classnames",
				String.join(",",types));



        //jerseyServlet.setInitParameter(
        //        "jersey.config.server.provider.classnames",
        //        FullPestoIdPServlet.class.getCanonicalName());
        //PasswordIdPServlet.class.getCanonicalName()
        
        server.start();
    }
	

    public void stop() throws Exception{
    	System.out.println("STOPPING REST IdP SERVER");
    	server.stop();
    }
}
