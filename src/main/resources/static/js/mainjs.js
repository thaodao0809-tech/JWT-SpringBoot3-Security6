$(function () {
    function showFeedback(message, kind) {
        var feedback = $('#feedback').text(message);
        if (message) {
            feedback.attr('data-kind', kind || 'error');
        } else {
            feedback.removeAttr('data-kind');
        }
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

    $('#loginForm').on('submit', function (event) {
        event.preventDefault();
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

    $('#showSignup').on('click', function () {
        $('#loginPanel').prop('hidden', true);
        $('#signupPanel').prop('hidden', false);
        showFeedback('');
        $('#fullName').trigger('focus');
    });

    $('#showLogin').on('click', function () {
        $('#signupPanel').prop('hidden', true);
        $('#loginPanel').prop('hidden', false);
        showFeedback('');
        $('#email').trigger('focus');
    });

    $('#signupForm').on('submit', function (event) {
        event.preventDefault();
        $.ajax({
            type: 'POST',
            url: '/auth/signup',
            contentType: 'application/json; charset=utf-8',
            dataType: 'json',
            data: JSON.stringify({
                fullName: $('#fullName').val(),
                email: $('#signupEmail').val(),
                password: $('#signupPassword').val()
            }),
            success: function () {
                var email = $('#signupEmail').val();
                $('#signupForm')[0].reset();
                $('#email').val(email);
                $('#signupPanel').prop('hidden', true);
                $('#loginPanel').prop('hidden', false);
                showFeedback('Đăng ký thành công. Hãy đăng nhập bằng tài khoản vừa tạo.', 'success');
                $('#password').trigger('focus');
            },
            error: function (e) {
                showFeedback(e.status === 409
                    ? 'Email này đã được đăng ký. Hãy đăng nhập hoặc dùng email khác.'
                    : e.responseJSON && e.responseJSON.detail
                        ? e.responseJSON.detail
                        : 'Đăng ký thất bại. Vui lòng thử lại.');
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
