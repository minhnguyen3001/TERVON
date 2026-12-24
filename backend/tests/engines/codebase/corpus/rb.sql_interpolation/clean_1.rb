# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def search(params)
    User.where('name LIKE ?', "%#{params[:q]}%")
  end
end
