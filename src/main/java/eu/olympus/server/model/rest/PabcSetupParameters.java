package eu.olympus.server.model.rest;

import java.util.Set;

public class PabcSetupParameters {
    private Set<String> attributeNames;

    public PabcSetupParameters(){

    }

    public PabcSetupParameters(Set<String> attributeNames) {
        this.attributeNames = attributeNames;
    }

    public Set<String> getAttributeNames() {
        return attributeNames;
    }

    public void setAttributeNames(Set<String> attributeNames) {
        this.attributeNames = attributeNames;
    }
}
