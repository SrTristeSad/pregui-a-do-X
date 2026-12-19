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
            "example.com"
        };
        String mode = arguments.getString("mode", "baseline");
        Bundle result = new Bundle();
        StringBuilder lines = new StringBuilder("\nprobe_uid=" + android.os.Process.myUid() + " mode=" + mode + "\n");
        int failures = 0;
        if (!mode.equals("baseline")) {
            for (String address : new String[] {"192.0.2.2", "fd42:7078::2"}) {
                for (int index = 0; index < names.length; index++) {
                    int code = dns(address, names[index], address.contains(":") ? 28 : 1);
                    int expected = index == 2 || (index == 1 && mode.equals("exception")) ? 0 : 3;
                    lines.append(address).append(' ').append(names[index])
                        .append(" rcode=").append(code).append(" expected=").append(expected).append('\n');
                    if (code != expected) failures++;
                }
            }
        }
        for (int index = 0; index < names.length; index++) {
            boolean expectResolved = index == 2 || mode.equals("baseline") ||
                (index == 1 && mode.equals("exception"));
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
            return addresses.length > 0;
        } catch (UnknownHostException ex) {
            lines.append("unresolved\n");
            return false;
        }
    }

    private static int dns(String server, String name, int type) {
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
                (response[0] & 255) * 256 + (response[1] & 255) != id) return -2;
            return response[3] & 15;
        } catch (SocketTimeoutException ex) {
            return -1;
        } catch (Exception ex) {
            return -3;
        }
    }
}
