-- Only the dedicated windows created by this run may supply test data.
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
    if operationName is not "start" and operationName is not "read" then error "Invalid action"
    with timeout of 25 seconds
        tell application "Safari"
            if operationName is "start" then
                set previousIDs to id of every window
                make new document with properties {URL:siteURL}
                set madeID to id of front window
                if previousIDs contains madeID then error "Test window not isolated" number 1401
                set w to window id madeID
                repeat 30 times
                    if (count of tabs of w) is not 1 then error "Test window changed" number 1401
                    if (URL of current tab of w as text) is siteURL then return (madeID as text)
                    delay 0.15
                end repeat
                error "Unexpected test URL" number 1401
            end if
            set madeID to (item 3 of argv as integer)
            set w to window id madeID
            if (count of tabs of w) is not 1 then error "Test window changed" number 1401
            set testPage to current tab of w
            if (URL of testPage as text) is not siteURL then error "Test URL changed" number 1401
            set pageText to text of testPage
            if (URL of testPage as text) is not siteURL then error "Test URL changed" number 1401
            return pageText
        end tell
    end timeout
end run
