package eu.olympus.server.model.rest;

import eu.olympus.model.IdentityProof;

public class SignatureAndIdProof {

	private String username;
	private long saltIndex;
	private String signature;
	private String idProof;
	
	public SignatureAndIdProof() {
	}
	
	public SignatureAndIdProof(String username, long saltIndex, String signature, String idProof) {
		this.username = username;
		this.saltIndex = saltIndex;
		this.signature = signature;
		this.idProof = idProof;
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

	public void setNonces(long saltIndex) {
		this.saltIndex = saltIndex;
	}

	public String getSignature() {
		return signature;
	}

	public void setSignature(String signature) {
		this.signature = signature;
	}

	public String getIdProof() {
		return idProof;
	}

	public void setIdProof(String idProof) {
		this.idProof = idProof;
	}

}
