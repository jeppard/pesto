package eu.olympus.server.rest;

import java.util.Properties;

import javax.ws.rs.client.Client;
import javax.ws.rs.client.ClientBuilder;
import javax.ws.rs.client.Entity;
import javax.ws.rs.core.MediaType;

import org.apache.commons.codec.binary.Base64;

import eu.olympus.server.PestoIdP;
import eu.olympus.server.model.rest.AddPartialSignatureRequest;


/**
 * REST wrapper for the IdP
 *
 */
public class PestoIdP2IdPRESTConnection extends PestoIdP {

	private String host;
	private Client client;
	
	/**
	 * Create a new rest connections to an IdP
	 * @param url includes port, eg. http://127.0.0.1:9090
	 */
	public PestoIdP2IdPRESTConnection(String url) throws Exception {
		super(null, 0);
		
/**
 * ONLY FOR BENCHMARKING		
 */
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
	    /**
	     * ONLY FOR BENCHMARKING		
	     */		
		
		this.host = url+"/idp/";
	    this.client = ClientBuilder.newClient();
	}
	
	
	@Override
	public void addPartialServerSignature(String ssid, byte[] signature) {
		AddPartialSignatureRequest request = new AddPartialSignatureRequest(ssid, Base64.encodeBase64String(signature));
		client.target(host+"addSignature").request().post(Entity.entity(request, MediaType.APPLICATION_JSON));
	}
}
