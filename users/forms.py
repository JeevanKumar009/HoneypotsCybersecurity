from django import forms
from .models import UserRegistrationModel


class UserRegistrationForm(forms.ModelForm):
    name = forms.CharField(
        widget=forms.TextInput(attrs={
            'pattern': '[a-zA-Z ]+',
            'placeholder': 'Enter your full name',
            'class': 'form-control'
        }), 
        required=True, 
        max_length=100
    )
    
    loginid = forms.CharField(
        widget=forms.TextInput(attrs={
            'pattern': '[a-zA-Z0-9]+',
            'placeholder': 'Choose a login ID',
            'class': 'form-control'
        }), 
        required=True, 
        max_length=100
    )
    
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={
            'pattern': '(?=.*\d)(?=.*[a-z])(?=.*[A-Z]).{8,}',
            'title': 'Must contain at least one number and one uppercase and lowercase letter, and at least 8 or more characters',
            'placeholder': 'Create a strong password',
            'class': 'form-control'
        }),
        required=True, 
        max_length=100
    )
    
    mobile = forms.CharField(
        widget=forms.TextInput(attrs={
            'pattern': '[56789][0-9]{9}',
            'placeholder': 'Enter 10-digit mobile number',
            'class': 'form-control'
        }), 
        required=True,
        max_length=100
    )
    
    email = forms.CharField(
        widget=forms.TextInput(attrs={
            'pattern': '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$',
            'placeholder': 'Enter your email address',
            'class': 'form-control',
            'type': 'email'
        }),
        required=True, 
        max_length=100
    )
    
    locality = forms.CharField(
        widget=forms.TextInput(attrs={
            'placeholder': 'Enter your locality/area',
            'class': 'form-control'
        }), 
        required=True, 
        max_length=100
    )
    
    address = forms.CharField(
        widget=forms.Textarea(attrs={
            'rows': 4,
            'placeholder': 'Enter your complete address',
            'class': 'form-control'
        }), 
        required=True, 
        max_length=250
    )
    
    city = forms.CharField(
        widget=forms.TextInput(attrs={
            'autocomplete': 'off',
            'pattern': '[A-Za-z ]+',
            'title': 'Enter Characters Only',
            'placeholder': 'Enter your city',
            'class': 'form-control'
        }), 
        required=True,
        max_length=100
    )
    
    state = forms.CharField(
        widget=forms.TextInput(attrs={
            'autocomplete': 'off',
            'pattern': '[A-Za-z ]+',
            'title': 'Enter Characters Only',
            'placeholder': 'Enter your state',
            'class': 'form-control'
        }), 
        required=True,
        max_length=100
    )
    
    status = forms.CharField(
        widget=forms.HiddenInput(), 
        initial='waiting', 
        max_length=100
    )

    class Meta():
        model = UserRegistrationModel
        fields = '__all__'