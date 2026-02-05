package eu.olympus.server.model.rest;

import java.util.List;

public class SignatureAndClaim {

	private String username;
	private long saltIndex;
	private String signature;
	private List<String> assertion;
	
	public SignatureAndClaim() {
	}
	
	public SignatureAndClaim(String username, long saltIndex, String signature, List<String> assertion) {
		this.username = username;
		this.saltIndex = saltIndex;
		this.signature = signature;
		this.assertion = assertion;
	}


	public String getUsername() {
		return username;
	}


	public void setUsername(String username) {
		this.username = username;
	}


	public long getSaltIndex() {
		return saltIndex;
	}


	public void setSaltIndex(long saltIndex) {
		this.saltIndex = saltIndex;
	}


	public String getSignature() {
		return signature;
	}


	public void setSignature(String signature) {
		this.signature = signature;
	}


	public List<String> getAssertion() {
		return assertion;
	}


	public void setAssertion(List<String> assertion) {
		this.assertion = assertion;
	}

}
