-- Only a fresh window owned by this run may supply data. Never activate Safari
-- or assume the frontmost window belongs to us.
on run argv
    if (count of argv) < 2 then error "Invalid arguments"
    set operationName to item 1 of argv
    set pageName to item 2 of argv
    if pageName is "dns" then
        set siteURL to "https://browserleaks.com/dns"
    else if pageName is "rtc" then
        set siteURL to "https://browserleaks.com/webrtc"
    else
        error "Invalid test"
    end if
    set opening to operationName is in {"start", "start-auto"}
    set automated to operationName is in {"start-auto", "read-auto", "finish-auto"}
    if not automated and operationName is not in {"start", "read"} then error "Invalid action"
    if automated then
        set tagText to last item of argv
        if (length of tagText) is not 32 then error "Invalid tag"
        repeat with c in characters of tagText
            if "0123456789abcdef" does not contain (contents of c) then error "Invalid tag"
        end repeat
        -- Fragments are local to the browser, not part of the HTTP request.
        set siteURL to siteURL & "#netkit-" & tagText
    end if
    if not opening and application "Safari" is not running then error "Safari quit" number 1401
    considering case
        with timeout of 22 seconds
            tell application "Safari"
                if opening then
                    set previousIDs to id of every window
                    make new document with properties {URL:siteURL}
                    -- Creation and navigation can be asynchronous. Wait for a
                    -- single new matching window, even if focus changes.
                    repeat 50 times
                        set matchesIDs to {}
                        set nowIDs to id of every window
                        repeat with candidate in nowIDs
                            set candidateID to contents of candidate
                            if previousIDs does not contain candidateID then
                                try
                                    set w to window id candidateID
                                    if (count of tabs of w) is 1 and (URL of current tab of w as text) is siteURL then set end of matchesIDs to candidateID
                                end try
                            end if
                        end repeat
                        if (count of matchesIDs) is 1 then return (item 1 of matchesIDs as text)
                        if (count of matchesIDs) > 1 then error "Ambiguous window" number 1401
                        delay 0.2
                    end repeat
                    error "Could not confirm new window" number 1402
                end if
                set madeID to item 3 of argv as integer
                set w to window id madeID
                if (id of w) is not madeID or (count of tabs of w) is not 1 then error "Test window changed" number 1401
                set testPage to current tab of w
                if (URL of testPage as text) is not siteURL then error "Test URL changed" number 1401
                if operationName is "finish-auto" then
                    -- Close just the one known tab, never the whole window.
                    if (count of tabs of w) is 1 and (URL of current tab of w as text) is siteURL then close testPage
                    return ""
                end if
                set pageText to text of testPage
                if (count of tabs of w) is not 1 or (URL of current tab of w as text) is not siteURL then error "Test URL changed" number 1401
                return pageText
            end tell
        end timeout
    end considering
end run
