package eu.olympus.server.model.rest;

public class OPRFRequest {

	private String ssid;
	private String username;
	private String element;

	public OPRFRequest() {
	}
	
	public OPRFRequest(String ssid, String username, String element) {
		this.ssid = ssid;
		this.username = username;
		this.element = element;
	}

	public String getSsid() {
		return ssid;
	}

	public void setSsid(String ssid) {
		this.ssid = ssid;
	}

	public String getUsername() {
		return username;
	}

	public void setUsername(String username) {
		this.username = username;
	}

	public String getElement() {
		return element;
	}
	
	public void setElement(String element) {
		this.element = element;
	}
	
}
