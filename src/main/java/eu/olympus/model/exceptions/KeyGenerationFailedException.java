package eu.olympus.model.exceptions;

public class KeyGenerationFailedException extends Exception {

	public KeyGenerationFailedException(Exception e) {
		super(e);
	}

	public KeyGenerationFailedException() {
		super();
	}

}
