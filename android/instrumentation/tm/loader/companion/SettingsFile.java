package tm.loader.companion;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

final class SettingsFile {
    private SettingsFile() {}

    static void replace(File destination, byte[] bytes) throws IOException {
        File temporary = File.createTempFile(destination.getName() + ".", ".tmp", destination.getParentFile());
        try {
            try (FileOutputStream stream = new FileOutputStream(temporary)) {
                stream.write(bytes);
                stream.getFD().sync();
            }
            if (!temporary.renameTo(destination)) {
                throw new IOException("Cannot replace " + destination.getName());
            }
        } catch (IOException error) {
            if (!temporary.delete() && temporary.exists()) {
                error.addSuppressed(new IOException("Cannot remove temporary settings file"));
            }
            throw error;
        }
    }
}
