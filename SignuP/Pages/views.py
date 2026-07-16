import re
import random # 1. Import random for OTP
from django.core.mail import send_mail # 2. Import mailer
from django.template.loader import render_to_string
from django.utils.html import strip_tags
from django.shortcuts import render, redirect
from django.contrib.auth.models import User
from django.contrib import messages
from django.contrib.auth import authenticate, login as auth_login, logout as auth_logout
from django.contrib.auth.tokens import default_token_generator
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.utils.encoding import force_bytes, force_str
from django.urls import reverse

def Home(request):
    return render(request, 'index.html')

def signup(request):
    if request.method == 'POST':
        name = request.POST.get('name')
        email = request.POST.get('email')
        password = request.POST.get('password')
        # Password Validation
        if len(password) < 8:
            messages.error(request, 'Password must be at least 8 characters long.')
            return redirect('signup')
        if not re.search(r'[a-z]', password):
            messages.error(request, 'Password must contain at least one lowercase letter.')
            return redirect('signup')
        if not re.search(r'[0-9]', password):
            messages.error(request, 'Password must contain at least one number.')
            return redirect('signup')
        if not re.search(r'[^a-zA-Z0-9]', password):
            messages.error(request, 'Password must contain at least one special character.')
            return redirect('signup')

        user = User.objects.filter(email=email).first()
        if user:
            if user.is_active:
                messages.error(request, 'An account with this email already exists.')
                return redirect('signup')
            else:
                # Update inactive user and resend OTP
                user.first_name = name
                user.set_password(password)
                user.save()
        else:
            username = email.split('@')[0]
            if User.objects.filter(username=username).exists():
                username = email

            user = User.objects.create_user(username=username, email=email, password=password)
            user.first_name = name
            user.is_active = False 
            user.save()

        # --- GENERATE AND SEND OTP ---
        otp = str(random.randint(100000, 999999))
        request.session['verify_email'] = email
        request.session['otp'] = otp 
        
        # Render HTML template for the email
        html_message = render_to_string('verification_email.html', {'name': name, 'otp': otp})
        plain_message = strip_tags(html_message)
        
        # This will appear in your terminal if you set EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend' in settings.py
        send_mail(
            'Your Verification Code',
            plain_message,
            'noreply@nexusplatform.com',
            [email],
            html_message=html_message,
            fail_silently=False,
        )
        
        return redirect('verify')

    return render(request, 'Signup.html')

def verify_email(request):
    email = request.session.get('verify_email', '')

    if request.method == 'POST':
        user_typed_otp = f"{request.POST.get('otp1', '')}{request.POST.get('otp2', '')}{request.POST.get('otp3', '')}{request.POST.get('otp4', '')}{request.POST.get('otp5', '')}{request.POST.get('otp6', '')}"
        real_otp = request.session.get('otp')
        
        if not real_otp or not email:
            messages.error(request, 'Session expired. Please sign up again or request a new code.')
            return redirect('signup')

        # Compare the typed code with the one saved in the session
        if user_typed_otp == real_otp:
            try:
                user = User.objects.get(email=email)
                user.is_active = True 
                user.save()
                
                # Clear session
                del request.session['otp']
                del request.session['verify_email']
                
                messages.success(request, 'Email verified! You can now log in.')
                return redirect('login')
            except User.DoesNotExist:
                messages.error(request, 'User not found.')
        else:
            messages.error(request, 'Invalid verification code.')

    return render(request, 'verify.html', {'email': email})

def login(request):
    if request.method == 'POST':
        email = request.POST.get('email')
        password = request.POST.get('password')

        try:
            user_obj = User.objects.get(email=email)
            username = user_obj.username
        except User.DoesNotExist:
            username = None

        user = authenticate(request, username=username, password=password)

        if user is not None:
            auth_login(request, user)
            return redirect('Home')
        else:
            messages.error(request, 'Invalid email/password, or email is not verified yet.')
            return redirect('login')

    return render(request, 'login.html')

def logout(request):
    auth_logout(request)
    messages.success(request, 'You have been logged out successfully.')
    return redirect('login')

def forgot_password(request):
    if request.method == 'POST':
        email = request.POST.get('email')
        try:
            user = User.objects.get(email=email)
            
            # Generate a secure token and user ID
            token = default_token_generator.make_token(user)
            uid = urlsafe_base64_encode(force_bytes(user.pk))
            
            # Create a reset link
            reset_link = request.build_absolute_uri(
                reverse('reset_password', kwargs={'uidb64': uid, 'token': token})
            )
            
            # Send the email
            send_mail(
                'Reset your password',
                f'Click here to reset your password: {reset_link}',
                'noreply@nexusplatform.com',
                [email],
                fail_silently=False,
            )
            messages.success(request, 'Password reset link sent to your email.')
        except User.DoesNotExist:
            messages.error(request, 'No user found with that email.')
            
    return render(request, 'forgot_password.html')

def reset_password(request, uidb64, token):
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        user = User.objects.get(pk=uid)
    except (TypeError, ValueError, OverflowError, User.DoesNotExist):
        user = None

    if user and default_token_generator.check_token(user, token):
        if request.method == 'POST':
            new_password = request.POST.get('password')
            
            # Password Validation
            if len(new_password) < 8:
                messages.error(request, 'Password must be at least 8 characters long.')
                return render(request, 'reset_password.html')
            if not re.search(r'[a-z]', new_password):
                messages.error(request, 'Password must contain at least one lowercase letter.')
                return render(request, 'reset_password.html')
            if not re.search(r'[0-9]', new_password):
                messages.error(request, 'Password must contain at least one number.')
                return render(request, 'reset_password.html')
            if not re.search(r'[^a-zA-Z0-9]', new_password):
                messages.error(request, 'Password must contain at least one special character.')
                return render(request, 'reset_password.html')

            user.set_password(new_password)
            user.save()
            messages.success(request, 'Password reset successful!')
            return redirect('login')
        return render(request, 'reset_password.html')
    else:
        messages.error(request, 'The reset link is invalid or has expired.')
        return redirect('forgot_password')