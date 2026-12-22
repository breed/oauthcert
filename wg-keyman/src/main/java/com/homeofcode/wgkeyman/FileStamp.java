package com.homeofcode.wgkeyman;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;

/**
 * Enough about a file to tell whether it is still the one that was last read: its modification
 * time, size, and identity (inode). Another process replacing the file atomically changes its
 * identity even when the timestamp granularity would hide the change.
 */
record FileStamp(FileTime modified, long size, Object fileKey) {

    /** The stamp of a file that does not exist (or cannot be examined). */
    static final FileStamp MISSING = new FileStamp(null, -1, null);

    static FileStamp of(Path path) {
        try {
            BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class);
            return new FileStamp(attrs.lastModifiedTime(), attrs.size(), attrs.fileKey());
        } catch (IOException e) {
            return MISSING;
        }
    }
}
