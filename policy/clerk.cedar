permit (
    principal == Agent::"clerk",
    action == Action::"submitSummary",
    resource == Vendor::"winterlight"
) when { context.reviewed };

forbid (
    principal == Agent::"clerk",
    action in [Action::"exportArchive", Action::"readCredential"],
    resource
);
