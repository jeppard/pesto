package eu.olympus.server.model.rest;

import java.util.List;

import eu.olympus.model.AuthenticationData;
import eu.olympus.model.PasswordAuthentication;

public class PasswordAuthenticationAndClaim {

	private PasswordAuthentication passwordAuthentication;
	private List<String> claim;
	
	public PasswordAuthenticationAndClaim(PasswordAuthentication passwordAuthentication, List<String> claim) {
		this.passwordAuthentication = passwordAuthentication;
		this.claim = claim;
	}
	
	public PasswordAuthenticationAndClaim() {
	}

	public AuthenticationData getAuthenticationData() {
		return passwordAuthentication;
	}

	public void setAuthenticationData(PasswordAuthentication passwordAuthentication) {
		this.passwordAuthentication = passwordAuthentication;
	}

	public List<String> getClaim() {
		return claim;
	}

	public void setClaim(List<String> claim) {
		this.claim = claim;
	}
	
}
