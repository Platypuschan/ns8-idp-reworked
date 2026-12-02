package org.nethserver.keycloak.guardian;

import org.keycloak.events.Event;
import org.keycloak.util.JsonSerialization;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import static java.nio.file.StandardOpenOption.*;

/** Private, bounded, local-only after-completion output. No HTTP or credentials. */
final class GuardianOutbox {
    private final Path directory;
    private final int limit;
    GuardianOutbox(Path directory, int limit) { this.directory = directory; this.limit = limit; }
    static String address(String value) {
        if (value == null || !(value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}") || value.matches("[0-9a-fA-F:]+") && value.contains(":")))
            throw new IllegalArgumentException("literal IP required");
        try {
            InetAddress ip = InetAddress.getByName(value); // regex above excludes DNS and zones
            if (ip.isAnyLocalAddress() || ip.isLoopbackAddress() || ip.isLinkLocalAddress() || ip.isMulticastAddress())
                throw new IllegalArgumentException("non-loopback unicast required");
            byte[] b = ip.getAddress();
            if (b.length == 4) {
                int first = b[0] & 255;
                if(first >= 240 || first == 0) throw new IllegalArgumentException("reserved IP");
                return ip.getHostAddress();
            }
            int[] words = new int[8];
            for(int i=0;i<8;i++) words[i]=((b[2*i]&255)<<8)|(b[2*i+1]&255);
            int best=-1,length=1;
            for(int i=0;i<8;) { if(words[i]!=0){i++;continue;} int j=i;while(j<8 && words[j]==0)j++; if(j-i>length){best=i;length=j-i;}i=j; }
            StringBuilder result = new StringBuilder();
            for(int i=0;i<8;i++) { if(i==best){result.append("::");i+=length-1;continue;} if(result.length()>0 && result.charAt(result.length()-1)!=':')result.append(':');result.append(Integer.toHexString(words[i])); }
            return result.toString();
        } catch(java.net.UnknownHostException ex) { throw new IllegalArgumentException("invalid IP"); }
    }
    synchronized void write(Event event) throws IOException {
        String id = event.getId();
        if (id == null || !UUID.fromString(id).toString().equals(id)) throw new IllegalArgumentException("canonical UUID required");
        byte[] body = JsonSerialization.writeValueAsBytes(Map.of("schema_version",1,"id",id,
            "occurred_at",Instant.ofEpochMilli(event.getTime()).toString(),"event","authentication_failed","source_ip",address(event.getIpAddress())));
        if (Files.isSymbolicLink(directory) || !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)
            || !Files.getPosixFilePermissions(directory).equals(PosixFilePermissions.fromString("rwx------"))) throw new IOException("private directory required");
        Path temporary = null;
        // Static JVM lock covers distinct provider instances, OS lock covers multiple processes.
        synchronized (GuardianOutbox.class) {
            Path lock = directory.resolve(".lock");
            try (FileChannel channel = FileChannel.open(lock, java.util.Set.of(CREATE, WRITE, LinkOption.NOFOLLOW_LINKS),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                 var held = channel.lock()) {
                try(var entries = Files.list(directory)) {
                    if(entries.filter(p -> !p.getFileName().toString().equals(".lock") && !p.getFileName().toString().equals("enabled")).limit(limit).count() >= limit)
                        throw new IOException("outbox capacity reached");
                }
                Path target = directory.resolve(id+".json");
                if(Files.exists(target,LinkOption.NOFOLLOW_LINKS)) throw new IOException("event already exists");
                temporary = Files.createTempFile(directory,".event-",".tmp",PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                try(FileChannel output = FileChannel.open(temporary, WRITE, LinkOption.NOFOLLOW_LINKS)) {
                    ByteBuffer data = ByteBuffer.wrap(body); while(data.hasRemaining())output.write(data); output.force(true);
                }
                Files.move(temporary,target,StandardCopyOption.ATOMIC_MOVE); temporary=null;
                try(FileChannel parent = FileChannel.open(directory,READ)) {parent.force(true);}
            } finally { if(temporary != null)Files.deleteIfExists(temporary); }
        }
    }
}
