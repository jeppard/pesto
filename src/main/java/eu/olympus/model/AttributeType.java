package eu.olympus.model;

import eu.olympus.protos.serializer.Serializer;

public enum AttributeType {
    STRING {
        @Override
        public String toString() {
            return "String";
        }
    },
    INTEGER {
        @Override
        public String toString() {
            return "Integer";
        }
    },
    DATE{
        @Override
        public String toString() {
            return "Date";
        }
    }; //TODO Decide all supported types

    //TODO better mapping?
    public static class ProtobufTypeTransformation {
        public static AttributeType fromProto(Serializer.AttributeType type){
            switch(type.name()){
                case "STRING": return  AttributeType.STRING;
                case "INTEGER": return  AttributeType.INTEGER;
                case "DATE": return  AttributeType.DATE;
                default:
                    return null;
            }
        }

        public static Serializer.AttributeType  toProto(AttributeType type){
            switch(type.name()){
                case "STRING": return  Serializer.AttributeType.STRING;
                case "INTEGER": return  Serializer.AttributeType.INTEGER;
                case "DATE": return  Serializer.AttributeType.DATE;
                default:
                    return null;
            }
        }
    }
}
