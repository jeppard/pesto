package eu.olympus.model;

import com.google.protobuf.ByteString;
import eu.olympus.protos.serializer.Serializer;

import java.util.Date;

public class Attribute {

    //TODO (an option for easy serialization is changing attr type to serializable and use ObjectInput/outputStream to get bytes
    private Object attr;
    private AttributeType type;

    public Attribute(Object attr, AttributeType type){
        this.attr=attr;
        this.type=type;
    }

    public Attribute(Integer attr){
        this.attr=attr;
        this.type=AttributeType.INTEGER;
    }

    public Attribute(String attr){
        this.attr=attr;
        this.type=AttributeType.STRING;
    }

    public Attribute(Date attr){
        this.attr=attr;
        this.type=AttributeType.DATE;
    }

    public Attribute(Serializer.Attribute attr){
        this.type= AttributeType.ProtobufTypeTransformation.fromProto( attr.getType());
        switch (type){
            case STRING:
                this.attr=new String(attr.getObj().toByteArray());
                break;
            case INTEGER:
                this.attr=IntFromByteArray(attr.getObj().toByteArray());
                break;
            case DATE:
                this.attr=new Date(bytesToLong(attr.getObj().toByteArray()));
                break;
            default:
                this.attr=null;
        }
    }

    public Object getAttr() {
        return attr;
    }

    public AttributeType getType() {
        return type;
    }

    @Override
    public String toString(){
        return attr.toString();
    }

    public Serializer.Attribute toProto(){
        byte[] objBytes=null;
        switch (type){
            case STRING:
                objBytes=((String) attr).getBytes();
                break;
            case INTEGER:
                objBytes=IntToByteArray((Integer) attr);
                break;
            case DATE:
                objBytes=longToBytes(((Date) attr).getTime());
                break;
            default:
                break;
        }
        return  Serializer.Attribute.newBuilder()
            .setObj(ByteString.copyFrom(objBytes))
            .setType(AttributeType.ProtobufTypeTransformation.toProto(type))
            .build();
    }

    private static byte[] IntToByteArray(int value) {
        return new byte[] {
            (byte)(value >> 24),
            (byte)(value >> 16),
            (byte)(value >> 8),
            (byte)value };
    }

    private static int IntFromByteArray(byte[] bytes) {
        return ((bytes[0] & 0xFF) << 24) |
            ((bytes[1] & 0xFF) << 16) |
            ((bytes[2] & 0xFF) << 8 ) |
            ((bytes[3] & 0xFF) << 0 );
    }

    private static byte[] longToBytes(long l) {
        byte[] result = new byte[8];
        for (int i = 7; i >= 0; i--) {
            result[i] = (byte)(l & 0xFF);
            l >>= 8;
        }
        return result;
    }

    private static long bytesToLong(byte[] b) {
        long result = 0;
        for (int i = 0; i < 8; i++) {
            result <<= 8;
            result |= (b[i] & 0xFF);
        }
        return result;
    }
}
