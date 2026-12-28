package org.daemoxcp.mail.system;

import java.nio.file.Files;
import java.nio.file.Path;

/** The files of the terminal menu in a folder of the test's own: never the server's. */
public final class MenuFiles {

    private MenuFiles() {}

    public static void in(Path folder) throws Exception {
        Files.createDirectories(folder);
        SetupState.file = folder.resolve("install.json");
        SetupState.lock = folder.resolve("install.lock");
        MenuChoices.file = folder.resolve("menu-choices");
        ServiceStart.pidFile = folder.resolve("panel.pid");
        ReinstallJob.dir = folder.resolve("logs");
        InstallQuestion.vmail = folder.resolve("vmail");
        InstallQuestion.installed = folder.resolve("mysql-virtual-domains.cf");
        InstallQuestion.wayBack = () -> true;
        InstallQuestion.halfway = () -> false;
    }

    /** One step of an installation, as its job writes it. */
    public static SetupState.Run now(SetupState.Run r, String id, SetupState.State state, String why, String fix) throws Exception {
        return SetupState.now(r, id, state, why, fix);
    }

    /** The job's lock, taken as another process would; closed, the installation is not at work any more. */
    public static AutoCloseable atWork() throws Exception {
        if (!SetupState.take()) throw new IllegalStateException("already taken");
        return SetupState::letGo;
    }
}
