$(function () {
    function showFeedback(message) {
        $('#feedback').text(message);
    }

    function loadProfile() {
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
        localStorage.removeItem('token');
        window.location.href = '/login';
    });
});
