package eu.olympus.server.model.rest;

import eu.olympus.model.IdentityProof;
import eu.olympus.model.PasswordAuthentication;

public class PasswordAuthenticationAndIDProof {

	private PasswordAuthentication passwordAuthentication;
	private String identityProof;
	
	public PasswordAuthenticationAndIDProof(PasswordAuthentication passwordAuthentication, String identityProof) {
		this.passwordAuthentication = passwordAuthentication;
		this.identityProof = identityProof;
	}
	
	public PasswordAuthenticationAndIDProof() {
	}

	public PasswordAuthentication getAuthenticationData() {
		return passwordAuthentication;
	}

	public void setAuthenticationData(PasswordAuthentication passwordAuthentication) {
		this.passwordAuthentication = passwordAuthentication;
	}

	public String getIdentityProof() {
		return identityProof;
	}

	public void setIdentityProof(String idProof) {
		this.identityProof = idProof;
	}
	
	
	
}
