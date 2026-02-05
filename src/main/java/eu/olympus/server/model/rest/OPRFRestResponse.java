package eu.olympus.server.model.rest;

import org.apache.milagro.amcl.BLS461.FP12;

public class OPRFRestResponse {

	private String ssid;
	private String element;
	
	public OPRFRestResponse() {
		
	}
	
	public OPRFRestResponse(String ssid, String element) {
		this.ssid = ssid;
		this.element = element;
	}

	public String getSsid() {
		return ssid;
	}

	public void setSsid(String ssid) {
		this.ssid = ssid;
	}

	public String getElement() {
		return element;
	}

	public void setElement(String element) {
		this.element = element;
	}
	
	public static FP12 getAsElement(byte[] bytes) {
		FP12 x = FP12.fromBytes(bytes);
		return x;
	}

}
