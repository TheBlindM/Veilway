UPDATE applications
SET type_id = 'ssh-tunnel',
    operations = REPLACE(operations, '"ssh.exec"', '"ssh.connect"')
WHERE type_id = 'ssh-exec';
