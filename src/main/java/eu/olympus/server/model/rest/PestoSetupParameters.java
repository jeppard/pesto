package eu.olympus.server.model.rest;

import java.math.BigInteger;
import java.util.List;

import eu.olympus.model.RSASharedKey;

public class PestoSetupParameters {
	private RSASharedKey sharedKey;
	private List<BigInteger> blindings;
	private List<BigInteger> secrets;
	private List<String> serverSetup;
	
	public PestoSetupParameters() {
	}

	public PestoSetupParameters(RSASharedKey sharedKey/*, Pairing p*/, List<BigInteger> blindings,
			List<BigInteger> secrets, List<String> serverSetup) {
		this.serverSetup = serverSetup;
		this.blindings = blindings;
		this.secrets = secrets;
		this.sharedKey = sharedKey;
	}


	public void setSharedKey(RSASharedKey sharedKey) {
		this.sharedKey = sharedKey;
	}

	public RSASharedKey getSharedKey() {
		return sharedKey;
	}
	
	public List<BigInteger> getBlindings() {
		return blindings;
	}

	public void setBlindings(List<BigInteger> blindings) {
		this.blindings = blindings;
	}

	public List<BigInteger> getSecrets() {
		return secrets;
	}

	public void setSecrets(List<BigInteger> secrets) {
		this.secrets = secrets;
	}
	
	public List<String> getServerSetup() {
		return serverSetup;
	}

	public void setServerSetup(List<String> serverSetup) {
		this.serverSetup = serverSetup;
	}
}
