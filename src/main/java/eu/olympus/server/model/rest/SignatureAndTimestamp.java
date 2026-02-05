package eu.olympus.server.model.rest;

import java.util.List;

public class SignatureAndTimestamp {

	private String username;
	private long saltIndex;
	private String signature;
	private long timestamp;

	public SignatureAndTimestamp(){

	}

	public SignatureAndTimestamp(String username, long saltIndex, String signature,long timestamp) {
		this.username = username;
		this.saltIndex = saltIndex;
		this.signature = signature;
		this.timestamp=timestamp;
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


	public void setSaltIndex(long nonces) {
		this.saltIndex = nonces;
	}


	public String getSignature() {
		return signature;
	}


	public void setSignature(String signature) {
		this.signature = signature;
	}

	public long getTimestamp() {
		return timestamp;
	}

	public void setTimestamp(long timestamp) {
		this.timestamp = timestamp;
	}
}
