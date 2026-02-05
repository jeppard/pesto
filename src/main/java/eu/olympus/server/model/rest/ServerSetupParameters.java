package eu.olympus.server.model.rest;

public class ServerSetupParameters {
	private Object cryptoParams;
//	private List<ServerInfo> serverSetup;
	
	
	public ServerSetupParameters() {
	}


	public ServerSetupParameters(Object cryptoParams) {
		this.cryptoParams = cryptoParams;
//		this.serverSetup = serverSetup;
	}


	public void setCryptoParams(Object cryptoParams) {
		this.cryptoParams = cryptoParams;
	}

	public Object getCryptoParams() {
		return cryptoParams;
	}
	
/*
	public void setServerSetup(List<ServerInfo> serverSetup) {
		this.serverSetup = serverSetup;
	}





	public List<ServerInfo> getServerSetup() {
		return serverSetup;
	}
	*/
	
}
