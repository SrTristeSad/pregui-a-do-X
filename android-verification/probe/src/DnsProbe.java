package br.preguicadox.dnsprobe;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class DnsProbe extends Instrumentation {
    private Bundle arguments;

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        arguments = args;
        start();
    }

    @Override public void onStart() {
        String[] names = {
            "pagead2.googlesyndication.com",
            "sb.scorecardresearch.com",
            "exoclick.com",
            "trafficjunky.net",
            "xapi.juicyads.com",
            "popcashjs.b-cdn.net",
            "nhentai.net",
            "example.com"
        };
        String mode = arguments.getString("mode", "baseline");
        Bundle result = new Bundle();
        StringBuilder lines = new StringBuilder("\nprobe_uid=" + android.os.Process.myUid() + " mode=" + mode + "\n");
        int failures = 0;
        if (!mode.equals("baseline")) {
            for (String address : new String[] {"192.0.2.2", "fd42:7078::2"}) {
                for (int index = 0; index < names.length; index++) {
                    DnsAnswer answer = dns(address, names[index], address.contains(":") ? 28 : 1);
                    boolean expectedBlocked = index < 6 && !mode.equals("baseline");
                    boolean blocked = answer.isBlocked();
                    lines.append(address).append(' ').append(names[index])
                        .append(" rcode=").append(answer.rcode)
                        .append(" answers=").append(answer.answerCount)
                        .append(" blocked=").append(blocked)
                        .append(" expectedBlocked=").append(expectedBlocked).append('\n');
                    if (blocked != expectedBlocked) failures++;
                }
            }
        }
        for (int index = 0; index < names.length; index++) {
            boolean expectResolved = index >= 6 || mode.equals("baseline");
            boolean resolved = systemDns(names[index], lines);
            if (resolved != expectResolved) failures++;
        }
        result.putString("stream", lines.append("failures=").append(failures).append('\n').toString());
        finish(failures == 0 ? Activity.RESULT_OK : Activity.RESULT_CANCELED, result);
    }

    private static boolean systemDns(String name, StringBuilder lines) {
        try {
            lines.append("Android resolver ").append(name).append(' ');
            InetAddress[] addresses = InetAddress.getAllByName(name);
            lines.append(Arrays.toString(addresses)).append('\n');
            return Arrays.stream(addresses).anyMatch(address ->
                !address.isAnyLocalAddress() && !address.isLoopbackAddress());
        } catch (UnknownHostException ex) {
            lines.append("unresolved\n");
            return false;
        }
    }

    private static DnsAnswer dns(String server, String name, int type) {
        int id = new java.util.Random().nextInt(65536);
        ByteArrayOutputStream query = new ByteArrayOutputStream();
        byte[] header = {(byte) (id >> 8), (byte) id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        query.write(header, 0, header.length);
        for (String label : name.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            query.write(bytes.length);
            query.write(bytes, 0, bytes.length);
        }
        query.write(0);
        query.write(0);
        query.write(type);
        query.write(0);
        query.write(1);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(InetAddress.getByName(server), 53);
            socket.setSoTimeout(11_000);
            byte[] payload = query.toByteArray();
            socket.send(new DatagramPacket(payload, payload.length));
            byte[] response = new byte[4096];
            DatagramPacket packet = new DatagramPacket(response, response.length);
            socket.receive(packet);
            if (packet.getLength() < 12 || (response[2] & 128) == 0 ||
                (response[0] & 255) * 256 + (response[1] & 255) != id) return new DnsAnswer(-2, 0, 0, 0);
            int rcode = response[3] & 15;
            int questions = (response[4] & 255) * 256 + (response[5] & 255);
            int answers = (response[6] & 255) * 256 + (response[7] & 255);
            int offset = 12;
            for (int i = 0; i < questions; i++) offset = skipName(response, offset, packet.getLength()) + 4;
            int addressRecords = 0;
            int sinkholeRecords = 0;
            for (int i = 0; i < answers && offset < packet.getLength(); i++) {
                offset = skipName(response, offset, packet.getLength());
                if (offset + 10 > packet.getLength()) break;
                int recordType = (response[offset] & 255) * 256 + (response[offset + 1] & 255);
                int size = (response[offset + 8] & 255) * 256 + (response[offset + 9] & 255);
                offset += 10;
                if (offset + size > packet.getLength()) break;
                if (recordType == type && ((recordType == 1 && size == 4) || (recordType == 28 && size == 16))) {
                    addressRecords++;
                    boolean zero = true;
                    for (int byteIndex = 0; byteIndex < size; byteIndex++) zero &= response[offset + byteIndex] == 0;
                    if (zero) sinkholeRecords++;
                }
                offset += size;
            }
            return new DnsAnswer(rcode, answers, addressRecords, sinkholeRecords);
        } catch (SocketTimeoutException ex) {
            return new DnsAnswer(-1, 0, 0, 0);
        } catch (Exception ex) {
            return new DnsAnswer(-3, 0, 0, 0);
        }
    }

    private static int skipName(byte[] message, int offset, int limit) {
        while (offset < limit) {
            int length = message[offset] & 255;
            if ((length & 0xc0) == 0xc0) return offset + 2;
            offset++;
            if (length == 0) return offset;
            offset += length;
        }
        return limit;
    }

    private static final class DnsAnswer {
        final int rcode;
        final int answerCount;
        final int addressRecords;
        final int sinkholeRecords;
        DnsAnswer(int rcode, int answerCount, int addressRecords, int sinkholeRecords) {
            this.rcode = rcode;
            this.answerCount = answerCount;
            this.addressRecords = addressRecords;
            this.sinkholeRecords = sinkholeRecords;
        }
        boolean isBlocked() {
            return rcode == 3 || (addressRecords > 0 && addressRecords == sinkholeRecords);
        }
    }
}
