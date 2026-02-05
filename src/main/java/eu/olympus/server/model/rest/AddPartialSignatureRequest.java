package eu.olympus.server.model.rest;

import javax.xml.bind.annotation.XmlRootElement;

@XmlRootElement
public class AddPartialSignatureRequest {

	private String ssid;
	private String signature;
	
	public AddPartialSignatureRequest() {
	}
	
	public AddPartialSignatureRequest(String ssid, String signature) {
		this.ssid = ssid;
		this.signature = signature;
	}

	public String getSsid() {
		return ssid;
	}

	public void setSsid(String ssid) {
		this.ssid = ssid;
	}

	public String getSignature() {
		return signature;
	}

	public void setSignature(String signature) {
		this.signature = signature;
	}
	
	

}
