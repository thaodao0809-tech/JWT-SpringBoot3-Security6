$(function () {
    function showFeedback(message) {
        $('#feedback').text(message);
    }

    function leaveSession() {
        localStorage.removeItem('token');
        window.location.href = '/login';
    }

    function loadProfile(retriedAfterRefresh) {
        $.ajax({
            type: 'GET',
            url: '/users/me',
            dataType: 'json',
            beforeSend: function (xhr) {
                if (localStorage.token) {
                    xhr.setRequestHeader('Authorization', 'Bearer ' + localStorage.token);
                }
            },
            success: function (data) {
                $('#profile').text(data.fullName + ' (' + data.email + ')');
                $('#images').attr('src', data.images);
            },
            error: function (e) {
                if (e.status === 401 && !retriedAfterRefresh) {
                    $.ajax({
                        type: 'POST',
                        url: '/auth/refresh',
                        dataType: 'json',
                        success: function (tokens) {
                            localStorage.token = tokens.token;
                            loadProfile(true);
                        },
                        error: function () {
                            leaveSession();
                        }
                    });
                    return;
                }
                if (e.status === 401) {
                    leaveSession();
                    return;
                }
                showFeedback(e.responseJSON && e.responseJSON.detail
                    ? e.responseJSON.detail
                    : 'Không thể tải hồ sơ.');
            }
        });
    }

    if (window.location.pathname === '/user/profile') {
        loadProfile();
    }

    $('#Login').on('click', function () {
        $.ajax({
            type: 'POST',
            url: '/auth/login',
            contentType: 'application/json; charset=utf-8',
            dataType: 'json',
            data: JSON.stringify({
                email: $('#email').val(),
                password: $('#password').val()
            }),
            success: function (data) {
                localStorage.token = data.token;
                window.location.href = '/user/profile';
            },
            error: function (e) {
                showFeedback(e.responseJSON && e.responseJSON.detail
                    ? e.responseJSON.detail
                    : 'Đăng nhập thất bại.');
            }
        });
    });

    $('#logout').on('click', function () {
        $.ajax({
            type: 'POST',
            url: '/auth/logout',
            success: leaveSession,
            error: function (e) {
                showFeedback(e.responseJSON && e.responseJSON.detail
                    ? e.responseJSON.detail
                    : 'Không thể hoàn tất đăng xuất. Hãy thử lại.');
            }
        });
    });
});
