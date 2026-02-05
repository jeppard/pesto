package eu.olympus.model;

import java.util.HashSet;
import java.util.Set;

public class Policy {

    private String messageToBeSigned;

    private Set<String> neededAttributes;

    private Set<RelationalOperation> relationalOperations;

    public Policy(Set<String> neededAttributes) {
        this.neededAttributes = new HashSet<>(neededAttributes);
    }

    public Policy(Set<String> neededAttributes, String messageToBeSigned) {
        this.neededAttributes = new HashSet<>(neededAttributes);
        this.messageToBeSigned=messageToBeSigned;
    }

    public Policy(Set<String> neededAttributes, Set<RelationalOperation> relationalOperations, String messageToBeSigned) {
        this.neededAttributes = new HashSet<>(neededAttributes);
        this.relationalOperations=new HashSet<>(relationalOperations);
        this.messageToBeSigned=messageToBeSigned;
    }

    public Set<String> getNeededAttributes() {
        return neededAttributes;
    }

    public String getMessageToBeSigned() {
        return messageToBeSigned;
    }

    public Set<RelationalOperation> getRelationalOperations() {
        return relationalOperations;
    }
}
